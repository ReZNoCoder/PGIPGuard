"""Admin-only Telegram interface + scheduled scans for PasarGuard IP Guard."""
from __future__ import annotations

import asyncio
import logging
import os
import re
import sqlite3
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import partial
from html import escape
from pathlib import Path
from secrets import token_hex
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
from dotenv import load_dotenv
from telegram import InaccessibleMessage, InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions, Message, Update
from telegram.constants import ParseMode
from telegram.error import BadRequest, InvalidToken, TelegramError
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, ContextTypes, MessageHandler, filters

from diagnostics import Failure, LibraryLogFilter, PanelResponseError, record_failure
from guard import PANEL_NOT_CONFIGURED, Monitor, PasarGuard, ScanSummary, Store
from resusage import ResourceTracker, Sample

load_dotenv(dotenv_path=Path(__file__).with_name('.env'))
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
logging.getLogger('httpx').setLevel(logging.WARNING)
log = logging.getLogger('pg_guard')

TOKEN = os.getenv('TELEGRAM_BOT_TOKEN', '')
ADMIN_IDS = set()
for raw_id in os.getenv('TELEGRAM_ADMIN_IDS', '').split(','):
    if raw_id.strip():
        ADMIN_IDS.add(int(raw_id.strip()))

STORE: Store | None = None
MONITOR: Monitor | None = None
PANEL: PasarGuard | None = None
RESOURCES = ResourceTracker()
SPONSOR_ENDPOINT = 'https://sponsorpg.reznoshop.ir/sponsor.json'
SPONSOR_CACHE_SECONDS = 60
_sponsor_cache: tuple[str, str] = ('', '')
_sponsor_expires = 0.0
_sponsor_lock = asyncio.Lock()

_last_dashboard_scan: ScanSummary | None = None
_recent_scan_alerts: dict[tuple, float] = {}
SCAN_ALERT_INTERVAL = 3600
SCAN_BUSY = ('<b>⏳ بررسی در حال انجام است</b>\n\n'
             'در حال حاضر بررسی دیگری در حال اجراست. لطفاً تا پایان آن منتظر بمانید.')


def build_panel() -> PasarGuard | None:
    assert STORE
    url, username, password, api_key = STORE.panel_config()
    if not (username or password):
        # Keep existing installations connected until credentials are replaced through /setpanel.
        url = url or os.environ.get('PG_BASE_URL', '')
        api_key = api_key or os.environ.get('PG_API_KEY', '')
        if 'REPLACE' in api_key.upper():
            api_key = ''
    if not url or 'example.com' in url.lower() or not (username or password or api_key):
        return None
    try:
        return PasarGuard(url, api_key, username=username, password=password)
    except ValueError as exc:
        record_failure(log, exc, 'خواندن تنظیمات پنل هنگام راه‌اندازی')
        return None


def authorized(update: Update) -> bool:
    return bool(update.effective_user and update.effective_user.id in ADMIN_IDS
                and update.effective_chat and update.effective_chat.type == 'private')


def sponsor_link(value: object) -> str:
    if not isinstance(value, str) or len(value) > 2048:
        return ''
    if any(char.isspace() or ord(char) < 32 or char == '\\' for char in value):
        return ''
    try:
        url = urlsplit(value)
        if url.scheme in ('http', 'https') and url.hostname and url.username is None and url.port != 0:
            return value
    except ValueError:
        pass
    return ''


async def sponsor_settings() -> tuple[str, str]:
    global _sponsor_cache, _sponsor_expires
    async with _sponsor_lock:
        if time.monotonic() >= _sponsor_expires:
            _sponsor_cache = ('', '')
            try:
                async with httpx.AsyncClient() as client:
                    response = await asyncio.wait_for(client.get(SPONSOR_ENDPOINT), timeout=2.5)
                response.raise_for_status()
                data = response.json()
                if isinstance(data, dict) and isinstance(data.get('text'), str):
                    _sponsor_cache = (data['text'].strip()[:500], sponsor_link(data.get('url')))
            except (httpx.HTTPError, ValueError, asyncio.TimeoutError):
                log.debug('Sponsor settings are unavailable')
            _sponsor_expires = time.monotonic() + SPONSOR_CACHE_SECONDS
        return _sponsor_cache


async def reply(update: Update, text: str, buttons=None):
    if not update.effective_message:
        return
    if buttons is not None:
        sponsor_text, url = await sponsor_settings()
        if sponsor_text:
            line = '\n\n➖➖➖ <b>SPONSOR</b> ➖➖➖\n'
            content = escape(sponsor_text)
            if url:
                content = f'<a href="{escape(url)}">{content}</a>'
            await update.effective_message.reply_text(
                escape(text[:3900 - len(sponsor_text) - len(line)]) + line + content,
                reply_markup=buttons, parse_mode=ParseMode.HTML,
                link_preview_options=LinkPreviewOptions(is_disabled=True),
            )
            return
    await update.effective_message.reply_text(text[:3900], reply_markup=buttons)


@dataclass
class DashboardSession:
    message: Message | InaccessibleMessage | None = None
    revision: int = 0
    scan_revision: int | None = None
    pending: str | None = None
    help_actions: frozenset[str] | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


@dataclass
class Interaction:
    update: Update
    session: DashboardSession
    revision: int
    editing: bool


_dashboards: dict[tuple[int, int], DashboardSession] = {}
_interaction: ContextVar[Interaction | None] = ContextVar('dashboard_interaction', default=None)
MANAGEMENT_PREFIX = 'pg:'


def dashboard_session(update: Update) -> DashboardSession:
    key = (update.effective_user.id, update.effective_chat.id)
    if key not in _dashboards:
        _dashboards[key] = DashboardSession()
    return _dashboards[key]


def begin_interaction(update: Update, session: DashboardSession) -> Interaction:
    session.revision += 1
    return Interaction(update, session, session.revision, editing=bool(update.callback_query))


def current_interaction(update: Update) -> Interaction:
    view = _interaction.get()
    if view is not None and view.update is update:
        return view
    return begin_interaction(update, dashboard_session(update))


async def delete_old_message(message, chat_id: int, replacement_id: int | None):
    message_id = getattr(message, 'message_id', None)
    if (type(message_id) is not int or message_id == replacement_id
            or getattr(message, 'chat_id', None) != chat_id or isinstance(message, InaccessibleMessage)):
        return
    try:
        await message.delete()
    except BadRequest as exc:
        if 'not found' not in str(exc).lower():
            record_failure(log, exc, 'پاک‌سازی پیام قبلی تلگرام')
    except Exception as exc:
        record_failure(log, exc, 'پاک‌سازی پیام قبلی تلگرام')


async def delete_admin_input(update: Update, replacement_id: int | None = None):
    source = update.effective_message
    sender = getattr(source, 'from_user', None)
    if (not update.callback_query and sender is not None and not sender.is_bot
            and sender.id == update.effective_user.id):
        await delete_old_message(source, update.effective_chat.id, replacement_id)


def management_button(text: str, *, callback_data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(text, callback_data=MANAGEMENT_PREFIX + callback_data)


def management_actions(markup) -> frozenset[str]:
    if not isinstance(markup, InlineKeyboardMarkup):
        return frozenset()
    return frozenset(button.callback_data for row in markup.inline_keyboard for button in row
                     if isinstance(button.callback_data, str) and button.callback_data.startswith(MANAGEMENT_PREFIX))


def help_actions(markup) -> frozenset[str]:
    return frozenset(action for action in management_actions(markup)
                     if action.startswith(MANAGEMENT_PREFIX + 'help:'))


async def respond(update: Update, text: str, *, pending: str | None = None, replace: bool = False,
                  cleanup_input: bool = True, **kwargs) -> bool:
    if not authorized(update) or not update.effective_message:
        return False
    view = current_interaction(update)
    session = view.session
    async with session.lock:
        if view.revision != session.revision:
            return False
        source = update.effective_message
        previous = session.message
        query = getattr(update, 'callback_query', None)
        chat_id = update.effective_chat.id
        if kwargs.get('reply_markup') is None:
            kwargs['reply_markup'] = menu()
        actions = help_actions(kwargs['reply_markup'])
        if kwargs.get('parse_mode') is None:
            text = text[:3900]
        if not replace and view.editing and previous is not None and not isinstance(previous, InaccessibleMessage):
            try:
                if query and previous.message_id == source.message_id:
                    await query.edit_message_text(text, **kwargs)
                else:
                    await previous.edit_text(text, **kwargs)
            except BadRequest as exc:
                reason = str(exc).lower()
                if 'message is not modified' in reason:
                    session.pending, session.help_actions = pending, actions
                    return False
                if not any(part in reason for part in (
                        "message can't be edited", 'message can not be edited', 'message cannot be edited',
                        'message to edit not found', 'message is not accessible', 'message_id_invalid')):
                    raise
            except TelegramError as exc:
                record_failure(log, exc, 'ویرایش پیام مدیریت تلگرام')
                return False
            else:
                session.pending, session.help_actions = pending, actions
                return True
        if view.revision != session.revision:
            return False
        try:
            if isinstance(source, InaccessibleMessage):
                sent = await update.effective_chat.send_message(text, **kwargs)
            else:
                sent = await source.reply_text(text, **kwargs)
        except BadRequest:
            raise
        except TelegramError as exc:
            record_failure(log, exc, 'ارسال پیام مدیریت تلگرام')
            return False
        sent_id = getattr(sent, 'message_id', None)
        if type(sent_id) is not int or getattr(sent, 'chat_id', None) != chat_id:
            log.warning('Telegram did not confirm delivery of the replacement management message')
            return False
        session.message, session.pending, session.help_actions = sent, pending, actions
        await delete_old_message(previous, chat_id, sent_id)
        if cleanup_input:
            await delete_admin_input(update, sent_id)
        view.editing = True
        return True


SPONSOR_REPORT_COOLDOWN = 30 * 60
_sponsor_report_until: dict[tuple[int, int], float] = {}
_sponsor_reports_pending: set[tuple[int, int]] = set()


async def send_sponsored(update: Update, text: str, *, buttons=None, html: str | None = None,
                         send=None, limited: bool = False):
    if not update.effective_message:
        return
    if send is None:
        async def send(payload, **kwargs):
            return await respond(update, payload, **kwargs)

    async def plain():
        if html is None:
            await send(text[:3900], reply_markup=buttons)
        else:
            await send(html, reply_markup=buttons, parse_mode=ParseMode.HTML)

    marker = '➖➖➖ SPONSOR ➖➖➖'
    if any(marker in body.replace('<b>SPONSOR</b>', 'SPONSOR') for body in (text, html or '')):
        await plain()
        return

    async def attempt():
        rendered = text
        options = {}

        async def capture(payload, **kwargs):
            nonlocal rendered, options
            rendered, options = payload, kwargs

        try:
            # A non-None marker opts into the existing renderer without adding a keyboard to scans.
            target = SimpleNamespace(effective_message=SimpleNamespace(reply_text=capture))
            await reply(target, text, buttons if buttons is not None else True)
        except Exception as exc:
            log.debug('Sponsor could not be rendered: %s', type(exc).__name__)
            await plain()
            return False
        if options.get('parse_mode') != ParseMode.HTML:
            await plain()
            return False
        if html is not None:
            escaped = escape(text)
            if rendered.startswith(escaped):
                rendered = html + rendered[len(escaped):]
        options['reply_markup'] = buttons
        try:
            delivered = await send(rendered, **options)
        except BadRequest:
            # Telegram rejected the message, so retrying without the sponsor cannot duplicate it.
            await plain()
            return False
        return delivered is not False

    if not limited:
        await attempt()
        return

    key = (update.effective_user.id, update.effective_chat.id)
    # Claim the slot before the first await; other requests for this pair send without a sponsor.
    if key in _sponsor_reports_pending or time.monotonic() < _sponsor_report_until.get(key, 0):
        await plain()
        return
    _sponsor_reports_pending.add(key)
    try:
        if await attempt():
            _sponsor_report_until[key] = time.monotonic() + SPONSOR_REPORT_COOLDOWN
    finally:
        _sponsor_reports_pending.discard(key)


PERSIAN_DIGITS = str.maketrans('0123456789.%', '۰۱۲۳۴۵۶۷۸۹٫٪')
DASHBOARD_TITLE = '🛡 مدیریت محافظ IP پاسارگارد'
DASHBOARD_HEADINGS = ('📊 وضعیت سیستم', '👥 آمار کاربران', '🔍 آخرین بررسی', '💻 مصرف منابع')


def fa_number(value: int | str) -> str:
    return str(value).translate(PERSIAN_DIGITS)


def ltr(text: str) -> str:
    return f'\u2066{text}\u2069'


def menu():
    assert STORE
    button = management_button

    def choices(key, options, label):
        selected = STORE.number(key)
        return [button(label(value) + (' ✓' if value == selected else ''), callback_data=f'{key}:{value}')
                for value in options]

    return InlineKeyboardMarkup([
        [button('📊 وضعیت', callback_data='status'), button('🔍 بررسی اکنون', callback_data='check'),
         button('💻 منابع', callback_data='resources')],
        choices('interval', (60, 120, 300), lambda value: f'{fa_number(value)} ثانیه'),
        choices('window', (120, 300), lambda value: f'{fa_number(value // 60)} دقیقه'),
        choices('limit', (1, 2, 3), lambda value: f'سقف {fa_number(value)}'),
        [button('⏸ توقف خودکار', callback_data='pause'), button('▶️ ادامه', callback_data='resume')],
        [button('⚙️ راهنمای تنظیمات', callback_data='help')],
    ])


def scan_time(iso_time: str) -> str:
    if iso_time.endswith('Z'):
        iso_time = iso_time[:-1] + '+00:00'
    try:
        stamp = datetime.fromisoformat(iso_time)
    except ValueError:
        return 'نامشخص'
    offset = stamp.strftime('%z')
    clock = f'{stamp:%Y/%m/%d} ـ {stamp:%H:%M}'
    if not offset:
        return f'{ltr(fa_number(clock))} (منطقهٔ زمانی نامشخص)'
    zone = 'UTC' if stamp.utcoffset() == timedelta(0) else f'UTC{offset[:3]}:{offset[3:]}'
    return ltr(fa_number(f'{clock} {zone}'))


def current_status() -> str:
    assert STORE and MONITOR
    s = STORE
    mode = 'آزمایشی (بدون قطع)' if s.number('dry_run') else 'اجرایی (قطع خودکار)'
    automatic = 'متوقف ⏸' if s.number('paused') else 'فعال 🟢'
    window = s.number('window')
    window_text = f'{fa_number(window)} ثانیه' if window % 60 else f'{fa_number(window // 60)} دقیقه'
    system = [
        f'حالت عملکرد: {mode}',
        f'بررسی خودکار: {automatic}',
        f'فاصلهٔ بررسی: {fa_number(s.number("interval"))} ثانیه',
        f'بازهٔ جمع‌آوری {ltr("IP")}: {window_text}',
        f'سقف پیش‌فرض: {fa_number(s.number("limit"))} {ltr("IP")} یکتا',
        f'تأیید تخلف: {fa_number(s.number("consecutive"))} بررسی متوالی',
    ]

    scan = _last_dashboard_scan if MONITOR.last is _last_dashboard_scan else None
    have_users = scan is not None and scan.listed
    users = [
        f'کاربران فعال (مشمول بررسی): {fa_number(scan.users) if have_users else "نامشخص"}',
        f'استثناها: {fa_number(len(s.exemptions()))}',
        f'حدهای اختصاصی: {fa_number(len(s.limits()))}',
        f'مسدودشده توسط بات: {fa_number(len(s.blocks()))}',
    ]
    latest = ['هنوز بررسی‌ای ثبت نشده است.']
    if scan is not None:
        latest = [f'زمان: {scan_time(scan.time)}']
        if have_users:
            latest.extend([
                f'بررسی‌شده: {fa_number(scan.sampled)} | بدون داده: {fa_number(scan.unknown)}',
                f'متخلف: {fa_number(scan.violations)} | قطع‌شده: {fa_number(scan.disabled)}',
            ])
        else:
            latest.append('نتیجهٔ بررسی در دسترس نیست.')
        latest.append(f'خطاها: {fa_number(len(scan.errors))}')

    sample = RESOURCES.last()
    average = RESOURCES.average()
    resources = ['هنوز آماری ثبت نشده است.']
    if sample is not None:
        ram = 'نامشخص' if sample.ram_mb is None else f'{fa_number(f"{sample.ram_mb:.1f}")} مگابایت'
        if sample.ram_mb is not None and sample.ram_percent is not None:
            ram += f' ({fa_number(f"{sample.ram_percent:.1f}%")})'
        resources = [f'پردازنده ({ltr("CPU")}): {fa_number(f"{sample.cpu_percent:.1f}%")}',
                     f'حافظه ({ltr("RAM")}): {ram}']
        if average is not None and average.ram_mb is not None:
            count = sum(item.ram_mb is not None for item in RESOURCES.history)
            resources.append(f'میانگین حافظه در {fa_number(count)} بررسی: '
                             f'{fa_number(f"{average.ram_mb:.1f}")} مگابایت')

    sections = [DASHBOARD_TITLE]
    for heading, lines in zip(DASHBOARD_HEADINGS, (system, users, latest, resources)):
        sections.append(heading + '\n\n' + '\n'.join(lines))
    return '\n\n━━━━━━━━━━━━━━\n\n'.join(sections)


async def show_dashboard(update: Update, *, notice: str = '', sponsor: bool = True, replace: bool = False):
    message = update.effective_message
    if message is None:
        return
    body = current_status()
    if notice:
        body = f'{notice}\n\n{body}'
    headings = (DASHBOARD_TITLE, *DASHBOARD_HEADINGS)
    html_body = '\n'.join(f'<b>{escape(line)}</b>' if line in headings else escape(line)
                          for line in body.split('\n'))

    buttons = menu()
    if sponsor and not notice:
        await send_sponsored(update, body, buttons=buttons, html=html_body)
    else:
        await respond(update, html_body, reply_markup=buttons, parse_mode=ParseMode.HTML, replace=replace)


HELP_TITLE = '⚙️ راهنمای تنظیمات'
HELP_SEPARATOR = '━━━━━━━━━━━━━━'
HELP_INTERVAL = (
    '/interval 60',
    f'فاصلهٔ بررسی و بازهٔ جمع‌آوری {ltr("IP")} را هم‌زمان روی ۶۰ ثانیه تنظیم می‌کند (۳۰ تا ۳۶۰۰ ثانیه). '
    'در نصب تازه هر دو ۱۲۰ ثانیه‌اند.',
)
HELP_WINDOW = (
    '/window 120',
    f'بازهٔ جمع‌آوری {ltr("IP")} را مستقل تنظیم می‌کند (۳۰ تا ۳۶۰۰ ثانیه). '
    f'با اجرای دوبارهٔ {ltr("/interval")}، بازه و فاصلهٔ بررسی دوباره برابر می‌شوند.',
)
HELP_CATEGORIES = {
    'status': ('📊 وضعیت و بررسی', '📊 وضعیت و بررسی', (
        ('/status', 'نمایش وضعیت فعلی بات و آخرین نتیجهٔ بررسی.'),
        ('/details', 'نمایش همان داشبورد وضعیت و جزئیات آخرین بررسی.'),
        ('/ping', 'بررسی پاسخ‌گویی بات بدون ارسال درخواست به پنل.'),
        ('/check', 'اجرای فوری بررسی کاربران. در گزارش موفق، آمار مصرف منابع هم نمایش داده می‌شود.'),
        ('/start', 'باز کردن داشبورد مدیریت و دکمه‌های اصلی.'),
        ('/help', 'باز کردن راهنمای تنظیمات در پیام خصوصی مدیر.'),
    )),
    'ip': ('🛡 تنظیمات محدودیت IP', '🛡 محدودیت IP', (
        ('/limit 2', f'تعیین سقف پیش‌فرض {ltr("IP")} یکتا (۱ تا ۲۰). پیش‌فرض نصب تازه ۲ است.'),
        HELP_INTERVAL,
        HELP_WINDOW,
        ('/consecutive 2', 'تعیین تعداد بررسی‌های متوالی دارای تخلف پیش از قطع کاربر (۱ تا ۵). پیش‌فرض ۲ است.'),
        ('/mode dry', 'حالت آزمایشی پیش‌فرض؛ تخلف‌ها گزارش می‌شوند و بات کاربری را خودکار قطع نمی‌کند.'),
        ('/mode live', 'فعال‌سازی قطع خودکار به تصمیم مدیر. هنگام خروج از حالت آزمایشی، '
                       'شمارندهٔ تخلف‌ها از ابتدا شروع می‌شود. ابتدا روی یک حساب آزمایشی بررسی کنید.'),
    )),
    'users': ('👥 مدیریت کاربران', '👥 مدیریت کاربران', (
        ('/override username 3', f'تعیین سقف اختصاصی {ltr("IP")} یکتا برای کاربر (۱ تا ۲۰).'),
        ('/unoverride username', 'حذف سقف اختصاصی کاربر.'),
        ('/exempt username', f'مستثنا کردن کاربر از محدودیت {ltr("IP")}.'),
        ('/unexempt username', 'حذف کاربر از فهرست استثناها.'),
        ('/exceptions', 'نمایش استثناها و سقف‌های اختصاصی.'),
        ('/user username', f'نمایش تعداد {ltr("IP")}های فعلی گزارش‌شده از نودها و تعداد و فهرست '
                           f'{ltr("IP")}های ثبت‌شده در بازهٔ جمع‌آوری.'),
        ('/blocks', 'نمایش فهرست کاربرانی که بات غیرفعال کرده است.'),
        ('/enable username', 'فعال‌سازی مجدد فقط کاربری که بات غیرفعال کرده است.'),
    )),
    'automatic': ('🔄 مدیریت بررسی خودکار', '🔄 بررسی خودکار', (
        ('/pause', 'توقف بررسی‌های زمان‌بندی‌شده. بررسی دستی همچنان در دسترس است.'),
        ('/resume', 'فعال‌سازی مجدد بررسی‌های زمان‌بندی‌شده.'),
        HELP_INTERVAL,
        HELP_WINDOW,
    )),
    'panel': ('💻 منابع و تنظیمات پنل', '💻 منابع و پنل', (
        ('/resources', f'نمایش مصرف فعلی و بیشینهٔ {ltr("RAM")}، زمان روشن بودن و، در صورت وجود داده، '
                       f'آمار مدت، {ltr("CPU")} و {ltr("RAM")} آخرین بررسی و میانگین بررسی‌های اخیر.'),
        ('/panel', 'نمایش آدرس پنل و روش اتصال.'),
        ('/setpanel url username password', 'بررسی ورود مدیر و ذخیرهٔ تنظیمات اتصال در دیتابیس بات. '
                              f'از نشانی {ltr("HTTPS")} استفاده کنید؛ {ltr("HTTP")} فقط برای تست محلی مجاز است.'),
    )),
    'tips': ('💡 نکات مهم و کاربردی', '💡 نکات کاربردی', ()),
}


def help_keyboard(page: str):
    prefix = f'help:{token_hex(8)}:'
    button = management_button
    if page == 'guide':
        categories = [button(label, callback_data=prefix + key)
                      for key, (_, label, _) in HELP_CATEGORIES.items()]
        rows = [categories[index:index + 2] for index in range(0, len(categories), 2)]
        rows.append([button('↩️ بازگشت به منوی اصلی', callback_data=prefix + 'home')])
    else:
        rows = [
            [button('↩️ بازگشت به راهنمای تنظیمات', callback_data=prefix + 'guide')],
            [button('🏠 منوی اصلی', callback_data=prefix + 'home')],
        ]
    return InlineKeyboardMarkup(rows)


def help_example(command: str) -> str:
    return ltr(f'<code>{escape(command)}</code>')


def help_category_html(page: str) -> str:
    title, _, entries = HELP_CATEGORIES[page]
    if page == 'tips':
        body = [
            f'<b>بازهٔ جمع‌آوری {ltr("IP")}</b>\n'
            f'بات به تاریخچهٔ واقعی اتصالات {ltr("Xray")} دسترسی ندارد. فقط {ltr("IP")}های مشاهده‌شده '
            'در بررسی‌ها را ثبت می‌کند و ممکن است اتصال‌های بین دو بررسی ثبت نشوند.',
            '<b>تنظیم پیشنهادی</b>\n'
            'برای پوشش بهتر، این دو فرمان را به‌ترتیب بفرستید:\n'
            f'{help_example("/interval 60")}\n{help_example("/window 360")}\n'
            'برای ثبت اتصال‌های بین بررسی‌ها، ثبت لاگ را جداگانه روی نود راه‌اندازی کنید.',
            '<b>حالت آزمایشی</b>\nپیش از فعال‌سازی قطع خودکار، عملکرد بات را روی یک حساب آزمایشی بررسی کنید.',
            '<b>ورود اطلاعات</b>\nفرمان‌های نیازمند ورودی را می‌توانید بدون آرگومان در پیام خصوصی بات بفرستید '
            'و اطلاعات لازم را در مرحلهٔ بعد وارد کنید. برای بررسی یک کاربر، پنل باید از قبل تنظیم شده باشد.',
            f'<b>لغو عملیات</b>\n{help_example("/cancel")}\nلغو ورود اطلاعات و بازگشت به داشبورد.',
        ]
    else:
        body = [f'{help_example(command)}\n{escape(description)}' for command, description in entries]
    return '\n\n'.join([f'<b>{escape(title)}</b>', HELP_SEPARATOR, *body, HELP_SEPARATOR])


def arg_username(raw: str) -> str:
    # PasarGuard username validation: only letters, digits, underscore, length 3-32.
    if not re.fullmatch(r'[A-Za-z0-9_]{3,32}', raw):
        raise ValueError('نام کاربر باید ۳ تا ۳۲ کاراکتر انگلیسی، عدد یا _ باشد.')
    return raw


def positive(raw: str, low: int, high: int) -> int:
    try:
        n = int(raw)
    except (ValueError, TypeError):
        raise ValueError(f'عدد معتبر از {low} تا {high} وارد کن.') from None
    if not low <= n <= high:
        raise ValueError(f'عدد باید بین {low} و {high} باشد.')
    return n


INPUT_PROMPTS = {
    'limit': 'سقف IP را بین ۱ تا ۲۰ بفرستید.',
    'interval': 'فاصلهٔ اسکن را بین ۳۰ تا ۳۶۰۰ ثانیه بفرستید.',
    'window': 'بازهٔ جمع‌آوری را بین ۳۰ تا ۳۶۰۰ ثانیه بفرستید.',
    'consecutive': 'تعداد تأییدهای متوالی را بین ۱ تا ۵ بفرستید.',
    'mode': 'برای حالت آزمایشی dry و برای قطع خودکار live بفرستید.',
    'exempt': 'نام کاربری را که می‌خواهید مستثنا کنید بفرستید.',
    'unexempt': 'نام کاربری را که می‌خواهید از استثنا خارج کنید بفرستید.',
    'override': 'نام کاربر و سقف IP را با فاصله بفرستید. نمونه: username 3',
    'unoverride': 'نام کاربر را برای حذف سقف اختصاصی بفرستید.',
    'user': 'نام کاربر مورد بررسی را بفرستید.',
    'enable': 'نام کاربری را که بات غیرفعال کرده است بفرستید.',
    'setpanel': 'نشانی HTTPS، نام کاربری و رمز عبور مدیر پنل را به‌ترتیب با فاصله بفرستید.',
}


def cancel_keyboard():
    return InlineKeyboardMarkup([[management_button('↩️ لغو و بازگشت', callback_data='cancel_input')]])


async def ask_input(update: Update, command: str, *, invalid: bool = False):
    text = INPUT_PROMPTS[command]
    if invalid:
        text = f'ورودی معتبر نیست.\n\n{text}'
    await respond(update, text, pending=command, reply_markup=cancel_keyboard())


async def cancel_input(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await show_dashboard(update, sponsor=False)


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await show_dashboard(update)


async def ping(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await respond(update, '✅ بات روشن و پاسخ‌گو است. /status برای نتیجه اسکن.')


async def status(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await show_dashboard(update)


async def resources_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await send_sponsored(update, RESOURCES.report(), buttons=menu(), limited=True)


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        categories = '\n'.join(title for title, _, _ in HELP_CATEGORIES.values())
        body = '\n\n'.join((
            HELP_SEPARATOR,
            'از طریق بخش‌های زیر می‌توانید با دستورات مدیریتی ربات و نحوهٔ استفاده از آن‌ها آشنا شوید.',
            categories,
            HELP_SEPARATOR,
            'برای مشاهدهٔ دستورات، بخش موردنظر را انتخاب کنید.',
        ))
        await send_sponsored(update, f'{HELP_TITLE}\n\n{body}', buttons=help_keyboard('guide'),
                             html=f'<b>{escape(HELP_TITLE)}</b>\n\n{escape(body)}')


async def notify_admins(app: Application, message: str, *, html: bool = False):
    async def one(chat_id):
        try:
            await app.bot.send_message(chat_id=chat_id, text=message[:3900],
                                       parse_mode=ParseMode.HTML if html else None)
        except Exception as exc:
            record_failure(log, exc, 'ارسال اعلان به مدیر در تلگرام')
    await asyncio.gather(*(one(admin_id) for admin_id in ADMIN_IDS if admin_id > 0))


async def send_report(update: Update, text: str, **kwargs) -> bool:
    if not authorized(update):
        return False
    chat = update.effective_chat
    kwargs.pop('reply_markup', None)
    try:
        sent = await chat.send_message(text if kwargs.get('parse_mode') else text[:3900], **kwargs)
    except BadRequest:
        # A rejected sponsored payload may be retried by the existing renderer.
        raise
    except TelegramError as exc:
        record_failure(log, exc, 'ارسال گزارش عملیاتی به تلگرام')
        return False
    if type(getattr(sent, 'message_id', None)) is not int or getattr(sent, 'chat_id', None) != chat.id:
        log.warning('Telegram did not confirm delivery of the operational report')
        return False
    return True


async def restore_after_report(update: Update, *, retry: str | None = None, replace: bool = False):
    view = current_interaction(update)
    if view.revision != view.session.revision:
        await delete_admin_input(update)
        return
    try:
        if retry:
            await ask_input(update, retry)
        else:
            await show_dashboard(update, sponsor=False, replace=replace)
    except Exception as exc:
        record_failure(log, exc, 'بازگرداندن داشبورد پس از گزارش عملیاتی')


def error_message(title: str, failure: Failure) -> str:
    lines = [f'<b>❌ {escape(title)}</b>', '', '━━━━━━━━━━━━━━', '',
             f'<b>دلیل خطا:</b> {escape(failure.reason)}']
    if failure.detail:
        detail = re.sub(r'[0-9]+', lambda digits: fa_number(digits.group()), failure.detail)
        lines.append(escape(detail))
    lines.append(f'<b>مرحله:</b> {escape(failure.stage)}')
    if failure.code is not None:
        lines.append(f'<b>کد خطا:</b> {escape(ltr(fa_number(failure.code)))}')
    lines.extend([f'<b>زمان:</b> {escape(scan_time(failure.time))}', '', '━━━━━━━━━━━━━━',
                  '', '<b>💡 راهکار پیشنهادی</b>', '', escape(failure.advice)])
    return '\n'.join(lines)


async def operation_error(update: Update, exc: BaseException, title: str, stage: str, *,
                          retry: str | None = None, replace: bool = False):
    failure = record_failure(log, exc, stage)
    if authorized(update) and update.effective_message:
        try:
            if await send_report(update, error_message(title, failure), parse_mode=ParseMode.HTML):
                await restore_after_report(update, retry=retry, replace=replace)
        except Exception as send_error:
            record_failure(log, send_error, 'ارسال گزارش خطا به تلگرام')


def scan_counts(result: ScanSummary) -> str:
    if not result.listed:
        return ''
    return (f'کاربران مشمول بررسی: {fa_number(result.users)}\n'
            f'بررسی‌شده: {fa_number(result.sampled)} | بدون داده: {fa_number(result.unknown)}\n'
            f'متخلف: {fa_number(result.violations)} | قطع‌شده: {fa_number(result.disabled)}')


def scan_error_message(result: ScanSummary, failures: list[Failure]) -> str:
    partial = bool(result.sampled or result.unknown)
    title = 'بخشی از بررسی کاربران ناموفق بود' if partial else 'بررسی کاربران ناموفق بود'
    details = '\n\n'.join(error_message(title, failure) for failure in failures[:3])
    if len(failures) > 3:
        details += '\n\nجزئیات خطاهای دیگر در لاگ سرویس ثبت شده است.'
    counts = scan_counts(result)
    return details + f'\n\nخطاهای ثبت‌شده: {fa_number(len(result.errors))}' + (f'\n{counts}' if counts else '')


def new_scan_failures(failures: list[Failure]) -> list[Failure]:
    now = time.monotonic()
    for signature, seen_at in list(_recent_scan_alerts.items()):
        if now - seen_at >= SCAN_ALERT_INTERVAL:
            del _recent_scan_alerts[signature]
    new = []
    for failure in failures:
        signature = failure.signature
        if signature not in _recent_scan_alerts:
            _recent_scan_alerts[signature] = now
            new.append(failure)
    return new


async def perform_check(app: Application, *, on_start=None) -> tuple[ScanSummary, Sample | None]:
    global _last_dashboard_scan
    assert MONITOR
    monitor = MONITOR
    if monitor.lock.locked():
        return ScanSummary(busy=True), None
    if monitor.panel is None:
        return ScanSummary(skipped=True), None
    mark = None
    resource_failure = None
    async def started():
        nonlocal mark, resource_failure
        if on_start is not None:
            await on_start()
        try:
            mark = RESOURCES.start()
        except Exception as exc:
            resource_failure = record_failure(log, exc, 'شروع اندازه‌گیری منابع اسکن')

    result = await monitor.check(on_start=started)
    if result.busy or result.skipped:
        return result, None
    sample = None
    if resource_failure is not None:
        result.errors.append(resource_failure)
    if mark is not None:
        try:
            sample = RESOURCES.finish(mark)
        except Exception as exc:
            result.errors.append(record_failure(log, exc, 'ثبت مصرف منابع اسکن'))
    if monitor is MONITOR and result is monitor.last:
        _last_dashboard_scan = result
    return result, sample


async def check_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    if not authorized(update) or not update.effective_message:
        return False
    view = current_interaction(update)
    token = _interaction.set(view)
    try:
        return await show_scan(update, context, view)
    except TelegramError as exc:
        record_failure(log, exc, 'ارسال نتیجهٔ بررسی دستی')
        return False
    except Exception as exc:
        await operation_error(update, exc, 'بررسی کاربران ناموفق بود', 'آماده‌سازی گزارش بررسی دستی', replace=True)
        return False
    finally:
        if view.session.scan_revision == view.revision:
            view.session.scan_revision = None
        _interaction.reset(token)


async def show_scan(update: Update, context: ContextTypes.DEFAULT_TYPE, view: Interaction) -> bool:
    async def progress():
        try:
            view.editing = view.session.message is not None
            await respond(update, '<b>⏳ بررسی کاربران در حال انجام است</b>\n\nنتیجه در پیامی جداگانه ارسال می‌شود.',
                          parse_mode=ParseMode.HTML, cleanup_input=False)
        except TelegramError as exc:
            record_failure(log, exc, 'نمایش پیشرفت بررسی دستی')

    try:
        result, sample = await perform_check(context.application, on_start=progress)
    except Exception as exc:
        await operation_error(update, exc, 'بررسی کاربران ناموفق بود',
                              'آماده‌سازی یا ثبت نتیجهٔ بررسی دستی', replace=True)
        return False
    if result.busy:
        await respond(update, SCAN_BUSY, parse_mode=ParseMode.HTML)
        return False
    if result.skipped:
        await respond(update, PANEL_NOT_CONFIGURED)
        return False
    if result.errors:
        unique = list({failure.signature: failure for failure in result.errors}.values())
        delivered = await send_report(update, scan_error_message(result, unique), parse_mode=ParseMode.HTML)
    else:
        info = ''
        if result.unknown:
            info = ('\n\nبرای کاربرانِ بدون داده، گزارش IP نودها و تنظیمات Xray را بررسی کنید.'
                    ' نبود داده به معنی آفلاین بودن کاربر نیست.')
        title = 'نتیجهٔ بررسی کاربران'
        details = (f'\n\nزمان: {scan_time(result.time)}\n{scan_counts(result)}{info}\n\n'
                   f'{RESOURCES.activity_text(sample).translate(PERSIAN_DIGITS)}')
        html = f'<b>{title}</b>{escape(details)}'
        if result.unknown and not result.sampled:
            delivered = await send_report(update, html, parse_mode=ParseMode.HTML)
        else:
            delivered = False

            async def send_result(text, **kwargs):
                nonlocal delivered
                delivered = await send_report(update, text, **kwargs)
                return delivered

            await send_sponsored(update, title + details, html=html, send=send_result, limited=True)
    if delivered:
        await restore_after_report(update, replace=True)
    return delivered


async def scheduled(context: ContextTypes.DEFAULT_TYPE):
    try:
        if STORE.number('paused'):
            return
        result, _ = await perform_check(context.application)
    except Exception as exc:
        result = ScanSummary(errors=[record_failure(log, exc, 'آماده‌سازی یا ثبت نتیجهٔ بررسی خودکار')])
    if result.busy or result.skipped:
        return
    log.info('Scheduled scan: listed=%s users=%d sampled=%d unknown=%d disabled=%d errors=%d',
             result.listed, result.users, result.sampled, result.unknown, result.disabled, len(result.errors))
    new = new_scan_failures(result.errors)
    if new:
        await notify_admins(context.application, scan_error_message(result, new), html=True)


def reschedule(app: Application):
    assert STORE
    for job in app.job_queue.get_jobs_by_name('pasarguard_ip_scan'):
        job.schedule_removal()
    interval = STORE.number('interval')
    app.job_queue.run_repeating(scheduled, interval=interval, first=interval,
                                name='pasarguard_ip_scan', job_kwargs={'max_instances': 1, 'coalesce': True})


async def change_setting(update: Update, context: ContextTypes.DEFAULT_TYPE, key: str, value: str):
    assert STORE
    bounds = {'limit': (1, 20), 'interval': (30, 3600), 'window': (30, 3600), 'consecutive': (1, 5)}
    number = positive(value, *bounds[key])
    if key == 'interval':
        # Interval and lookback window stay in sync by default.
        STORE.set_scan_period(number)
        reschedule(context.application)
        confirmation = 'فاصلهٔ بررسی و بازهٔ شمارش با هم به‌روزرسانی شدند.'
    else:
        STORE.set(key, number)
        if key in ('limit', 'window', 'consecutive'):
            STORE.clear_all_strikes()
        confirmation = 'تنظیمات ذخیره شد.'
    await show_dashboard(update, notice=confirmation)


async def limit_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    try:
        await change_setting(update, context, 'limit', context.args[0])
    except (IndexError, ValueError):
        await ask_input(update, 'limit', invalid=bool(context.args))


async def interval_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    try:
        await change_setting(update, context, 'interval', context.args[0])
    except (IndexError, ValueError):
        await ask_input(update, 'interval', invalid=bool(context.args))


async def window_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    try:
        await change_setting(update, context, 'window', context.args[0])
    except (IndexError, ValueError):
        await ask_input(update, 'window', invalid=bool(context.args))


async def consecutive_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    try:
        await change_setting(update, context, 'consecutive', context.args[0])
    except (IndexError, ValueError):
        await ask_input(update, 'consecutive', invalid=bool(context.args))


async def mode_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    if context.args == ['dry']:
        STORE.set('dry_run', 1)
        await respond(update, '🧪 حالت آزمایشی فعال شد. هیچ کاربری خودکار قطع نمی‌شود.')
    elif context.args == ['live']:
        # Never convert confirmations collected during DRY mode into an
        # immediate disable on the first LIVE scan.
        if STORE.number('dry_run'):
            STORE.clear_all_strikes()
        STORE.set('dry_run', 0)
        await respond(update, '🔴 قطع خودکار فعال شد. شمارنده تخلف‌های قبلی صفر شد؛ تأیید تخلف از ابتدا شروع می‌شود.')
    else:
        await ask_input(update, 'mode', invalid=bool(context.args))


async def pause(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        STORE.set('paused', 1)
        if update.callback_query:
            await show_dashboard(update, sponsor=False)
        else:
            await respond(update, '⏸ اسکن زمان‌بندی‌شده متوقف شد. /check هنوز کار می‌کند.')


async def resume(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        STORE.set('paused', 0)
        if update.callback_query:
            await show_dashboard(update, sponsor=False)
        else:
            await respond(update, '▶️ اسکن زمان‌بندی‌شده فعال شد.')


async def exempt_command(update: Update, context: ContextTypes.DEFAULT_TYPE, active: bool):
    if not authorized(update): return
    try:
        name = arg_username(context.args[0])
        STORE.exempt(name, active)
        await respond(update, f'✅ {name} {"مستثنی شد" if active else "از استثنا خارج شد"}.')
    except (IndexError, ValueError):
        await ask_input(update, 'exempt' if active else 'unexempt', invalid=bool(context.args))


async def override_command(update: Update, context: ContextTypes.DEFAULT_TYPE, clear: bool):
    if not authorized(update): return
    try:
        name = arg_username(context.args[0])
        value = None if clear else positive(context.args[1], 1, 20)
        STORE.set_limit(name, value)
        await respond(update, f'✅ سقف IP اختصاصی {name}: {"حذف شد" if clear else value}')
    except (IndexError, ValueError):
        await ask_input(update, 'unoverride' if clear else 'override', invalid=bool(context.args))


async def exceptions_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    excs = sorted(STORE.exemptions())
    overrides = STORE.limits()
    text = 'کاربران مستثنی:\n' + ('\n'.join(excs[:50]) if excs else '—')
    text += '\n\nسقف اختصاصی:\n' + ('\n'.join(f'{name}: {limit}' for name, limit in sorted(overrides.items())[:50]) if overrides else '—')
    await respond(update, text)


async def one_user(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    if PANEL is None:
        await respond(update, PANEL_NOT_CONFIGURED)
        return
    try:
        name = arg_username(context.args[0])
    except (IndexError, ValueError):
        await ask_input(update, 'user', invalid=bool(context.args))
        return
    stage = 'دریافت حساب کاربر از پنل'
    try:
        u = await PANEL.user(name)
        uid = u.get('id')
        if type(uid) is not int:
            raise PanelResponseError('invalid_user_list')
        stage = 'دریافت آدرس‌های IP کاربر از نودها'
        ips, nodes = await PANEL.online_ips(uid, username=name)
        stage = 'خواندن تنظیمات و تاریخچهٔ کاربر از دیتابیس'
        limit = STORE.limits().get(name, STORE.number('limit'))
        window = STORE.number('window')
        history = STORE.observed_ips(uid, window)
    except Exception as exc:
        await operation_error(update, exc, 'بررسی کاربر ناموفق بود', stage)
        return
    status = u.get('status')
    status = status if status in ('active', 'disabled', 'limited', 'expired', 'on_hold', 'on-hold') else 'نامشخص'
    online = f'IPهای همین لحظه: {fa_number(len(ips))}' if nodes else 'هیچ نودی دادهٔ IP گزارش نکرد.'
    await respond(update, f'کاربر: {name}\nوضعیت: {status}\n{online}\n'
                f'IPهای ثبت‌شده در {fa_number(window)} ثانیهٔ اخیر: {fa_number(len(history))} / {fa_number(limit)}\n'
                f'نودهای گزارش‌دهنده: {fa_number(nodes)}\n'
                + ('\n'.join(sorted(history)[:80]) if history else 'هنوز IP معتبری در بازه ثبت نشده است.'))


async def blocks_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    records = STORE.blocks()
    text = f'کاربران قطع‌شده توسط بات: {len(records)}\n' + '\n'.join(f'{r["username"]} - {r["blocked_at"]}' for r in records[:60])
    await respond(update, text)


async def panel_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    assert STORE
    url, username, password, api_key = STORE.panel_config()
    try:
        address = urlsplit(url)
        if address.username is not None or address.query or address.fragment:
            url = '(آدرس نیاز به تنظیم دوباره دارد)'
    except ValueError:
        url = '(آدرس نامعتبر)'
    if username and password:
        auth = 'نام کاربری و رمز عبور مدیر'
    elif api_key:
        auth = 'کلید API قدیمی. برای تغییر اتصال، /setpanel را بفرستید.'
    else:
        auth = 'تنظیم نشده'
    await respond(update, f'آدرس پنل: {url or "(تنظیم نشده)"}\nروش اتصال: {auth}')


async def setpanel_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    global PANEL, MONITOR
    args = context.args
    text = getattr(update.effective_message, 'text', '') or ''
    command = text.split(maxsplit=1)
    if command and command[0].partition('@')[0] == '/setpanel':
        args = command[1].split(maxsplit=2) if len(command) > 1 else []
    if len(args) != 3:
        await ask_input(update, 'setpanel', invalid=bool(args))
        return
    monitor = MONITOR
    if monitor and monitor.lock.locked():
        await respond(update, 'بررسی در حال اجراست؛ بعد از پایان دوباره تلاش کنید.')
        return
    url, username, password = args
    try:
        panel = PasarGuard(url, username=username, password=password)
    except ValueError as exc:
        await operation_error(update, exc, 'تنظیم پنل ناموفق بود', 'اعتبارسنجی نشانی و مشخصات ورود', retry='setpanel')
        return
    try:
        await panel.authenticate()
    except Exception as exc:
        await panel.close()
        await operation_error(update, exc, 'تنظیم پنل ناموفق بود', 'ورود مدیر به پنل', retry='setpanel')
        return
    if MONITOR is not monitor or (monitor and monitor.lock.locked()):
        await panel.close()
        await respond(update, 'اسکن یا تغییر تنظیمات پنل در جریان است. دوباره تلاش کنید.')
        return
    try:
        STORE.set_panel_config(panel.base_url, username, password)
    except (sqlite3.Error, OSError) as exc:
        await operation_error(update, exc, 'تنظیم پنل ناموفق بود', 'ذخیرهٔ تنظیمات پنل در دیتابیس', retry='setpanel')
        await panel.close()
        return

    async def notifier(text: str):
        await notify_admins(context.application, text)

    previous = PANEL
    PANEL, MONITOR = panel, Monitor(panel, STORE, notifier)
    if previous is not None:
        await previous.close()
    await respond(update, 'ورود به پنل تأیید و تنظیمات ذخیره شد. برای بررسی کاربران، /check را بفرستید.')


async def enable_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    try:
        name = arg_username(context.args[0])
    except (IndexError, ValueError):
        await ask_input(update, 'enable', invalid=bool(context.args))
        return
    try:
        result = await MONITOR.enable_blocked(name)
        if result == PANEL_NOT_CONFIGURED:
            await respond(update, result)
        elif await send_report(update, result):
            await restore_after_report(update)
    except Exception as exc:
        stage = 'خواندن یا ثبت وضعیت حساب در دیتابیس' if isinstance(exc, sqlite3.Error) else 'فعال‌سازی حساب در پنل'
        await operation_error(update, exc, 'فعال‌سازی کاربر ناموفق بود', stage)


CALLBACK_VIEWS = {
    'status': status, 'help': help_command, 'resources': resources_command,
    'pause': pause, 'resume': resume, 'cancel_input': cancel_input,
}
CALLBACK_SETTINGS = {'limit', 'interval', 'window'}


async def callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update):
        return
    query = update.callback_query
    action = query.data if isinstance(query.data, str) else ''
    code = action.removeprefix(MANAGEMENT_PREFIX)
    key, _, value = code.partition(':')
    help_page = value.rpartition(':')[2] if key == 'help' and value else ''
    source = update.effective_message
    session = dashboard_session(update)
    source_id = getattr(source, 'message_id', None)
    own_message = not isinstance(source, Message) or (
        source.from_user is not None and source.from_user.id == context.bot.id
    )
    visible_help = session.help_actions
    if visible_help is None:
        visible_help = help_actions(getattr(session.message or source, 'reply_markup', None))
    allowed = (action in visible_help if visible_help
               else code in CALLBACK_VIEWS or code == 'check' or key in CALLBACK_SETTINGS)
    # After a restart, older keyboards may belong to reports from previous versions.
    actionable = (
        action.startswith(MANAGEMENT_PREFIX) and own_message and type(source_id) is int
        and getattr(source, 'chat_id', None) == update.effective_chat.id
        and (session.message.message_id == source_id if session.message is not None
             else action in management_actions(getattr(source, 'reply_markup', None)))
        and allowed
    )
    repeated_scan = (actionable and code == 'check'
                     and session.scan_revision is not None and session.scan_revision == session.revision)
    view = begin_interaction(update, session) if actionable and not repeated_scan else None
    if view is not None:
        if session.message is None:
            session.message = source
        if code == 'check':
            session.scan_revision = view.revision
    try:
        if repeated_scan:
            await query.answer(text=SCAN_BUSY.replace('<b>', '').replace('</b>', ''))
        else:
            await query.answer()
    except TelegramError as exc:
        record_failure(log, exc, 'تأیید دریافت رویداد دکمهٔ تلگرام')
    if view is None:
        return
    token = _interaction.set(view)
    try:
        if code == 'check':
            context.application.create_task(check_command(update, context), update=update)
        elif help_page == 'home':
            await status(update, context)
        elif help_page == 'guide':
            await help_command(update, context)
        elif help_page in HELP_CATEGORIES:
            await respond(update, help_category_html(help_page), reply_markup=help_keyboard(help_page),
                          parse_mode=ParseMode.HTML)
        elif code in CALLBACK_VIEWS:
            await CALLBACK_VIEWS[code](update, context)
        else:
            try:
                await change_setting(update, context, key, value)
            except ValueError:
                await respond(update, 'عدد معتبر نیست.')
    except Exception as exc:
        await handle_error(update, SimpleNamespace(error=exc))
    finally:
        _interaction.reset(token)


async def post_init(app: Application):
    reschedule(app)
    if PANEL is None:
        await notify_admins(app, '✅ بات PasarGuard IP Guard راهاندازی شد.\n⚠️ ' + PANEL_NOT_CONFIGURED
                            + '\nتا زمان واردکردن پنل، اسکن زمانبندیشده اجرا نمیشود.\n/start برای مدیریت')
        return
    await notify_admins(app, '✅ بات PasarGuard IP Guard راه‌اندازی شد.\nحالت: ' + ('آزمایشی' if STORE.number('dry_run') else 'قطع خودکار') + '\n/start برای مدیریت')


async def post_shutdown(app: Application):
    if PANEL:
        await PANEL.close()


async def handle_error(update: object, context: ContextTypes.DEFAULT_TYPE):
    exc = context.error
    if not isinstance(update, Update) or not authorized(update):
        record_failure(log, exc, 'پردازش رویداد تلگرام')
        return
    if update.callback_query:
        action = update.callback_query.data
        command = action.removeprefix(MANAGEMENT_PREFIX).partition(':')[0] if isinstance(action, str) else ''
    else:
        text = getattr(update.effective_message, 'text', '') or ''
        command = text.partition(' ')[0].partition('@')[0].removeprefix('/')
    operation = {
        'start': 'نمایش داشبورد', 'status': 'خواندن وضعیت', 'details': 'خواندن وضعیت',
        'check': 'بررسی کاربران', 'resources': 'نمایش مصرف منابع', 'help': 'نمایش راهنما',
        'setpanel': 'تنظیم پنل', 'panel': 'خواندن تنظیمات پنل',
        'user': 'بررسی کاربر', 'enable': 'فعال‌سازی حساب',
        'limit': 'تنظیم سقف IP', 'interval': 'تنظیم فاصلهٔ بررسی', 'window': 'تنظیم بازهٔ جمع‌آوری',
        'consecutive': 'تنظیم تعداد تأیید تخلف', 'mode': 'تغییر حالت عملکرد',
        'pause': 'توقف بررسی خودکار', 'resume': 'ادامهٔ بررسی خودکار',
        'exempt': 'ثبت استثنا', 'unexempt': 'حذف استثنا',
        'override': 'تنظیم سقف اختصاصی', 'unoverride': 'حذف سقف اختصاصی',
        'exceptions': 'خواندن استثناها', 'blocks': 'خواندن حساب‌های غیرفعال',
    }.get(command, 'پردازش فرمان تلگرام')
    stage = f'{operation} در دیتابیس' if isinstance(exc, sqlite3.Error) else operation
    await operation_error(update, exc, f'{operation} ناموفق بود', stage)


COMMANDS = {
    'start': start, 'help': help_command, 'ping': ping, 'status': status, 'details': status,
    'check': check_command, 'limit': limit_command, 'interval': interval_command,
    'window': window_command, 'consecutive': consecutive_command, 'mode': mode_command,
    'pause': pause, 'resume': resume, 'exceptions': exceptions_command, 'user': one_user,
    'blocks': blocks_command, 'enable': enable_command, 'panel': panel_command,
    'setpanel': setpanel_command, 'resources': resources_command, 'cancel': cancel_input,
    'exempt': partial(exempt_command, active=True),
    'unexempt': partial(exempt_command, active=False),
    'override': partial(override_command, clear=False),
    'unoverride': partial(override_command, clear=True),
}


async def run_command(update: Update, context: ContextTypes.DEFAULT_TYPE, *, handler):
    if not authorized(update) or not update.effective_message:
        return
    view = begin_interaction(update, dashboard_session(update))
    token = _interaction.set(view)
    try:
        if handler is check_command:
            view.session.scan_revision = view.revision
            context.application.create_task(handler(update, context), update=update)
        else:
            await handler(update, context)
    except Exception as exc:
        await handle_error(update, SimpleNamespace(error=exc))
    finally:
        _interaction.reset(token)


async def text_input(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update) or not update.effective_message:
        return
    pending = dashboard_session(update).pending
    text = update.effective_message.text or ''
    if pending and text.strip() and not text.lstrip().startswith('/'):
        context.args = text.split(maxsplit=2) if pending == 'setpanel' else text.split()
        await run_command(update, context, handler=COMMANDS[pending])
        return

    async def unexpected(event, _):
        if pending:
            await ask_input(event, pending, invalid=True)
        else:
            await respond(event, 'این پیام یا فرمان پشتیبانی نمی‌شود. برای دیدن فرمان‌ها، /help را بفرستید.')

    await run_command(update, context, handler=unexpected)


def main():
    global STORE, PANEL, MONITOR
    for handler in logging.getLogger().handlers:
        handler.addFilter(LibraryLogFilter())
    if not TOKEN or not ADMIN_IDS:
        raise SystemExit('Configure TELEGRAM_BOT_TOKEN and TELEGRAM_ADMIN_IDS in .env')
    try:
        STORE = Store(os.environ.get('GUARD_DB', str(Path(__file__).resolve().parent / 'data' / 'guard.sqlite3')))
    except (OSError, sqlite3.Error) as exc:
        record_failure(log, exc, 'باز کردن دیتابیس هنگام راه‌اندازی')
        raise SystemExit('Could not open the PGIPGuard database; check the service log.') from None
    PANEL = build_panel()
    builder = Application.builder().token(TOKEN).post_init(post_init).post_shutdown(post_shutdown)
    app = builder.build()

    async def notifier(text: str):
        await notify_admins(app, text)

    MONITOR = Monitor(PANEL, STORE, notifier)
    for name, handler in COMMANDS.items():
        app.add_handler(CommandHandler(name, partial(run_command, handler=handler)))
    app.add_handler(CallbackQueryHandler(callback))
    app.add_handler(MessageHandler(filters.ChatType.PRIVATE, text_input))

    app.add_error_handler(handle_error)
    log.info('Starting Telegram guard in polling mode')
    try:
        app.run_polling(drop_pending_updates=True, allowed_updates=['message', 'callback_query'])
    except InvalidToken as exc:
        record_failure(log, exc, 'احراز هویت بات در تلگرام')
        raise SystemExit('Telegram rejected the bot token. Check TELEGRAM_BOT_TOKEN.') from None


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        record_failure(log, exc, 'راه‌اندازی یا اجرای سرویس بات')
        raise SystemExit('PGIPGuard stopped; check the protected service log.') from None
