"""Admin-only Telegram interface + scheduled scans for PasarGuard IP Guard."""
from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from dotenv import load_dotenv
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions, Update
from telegram.constants import ParseMode
from telegram.error import BadRequest
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, ContextTypes

from guard import PANEL_NOT_CONFIGURED, Monitor, PasarGuard, Store
from resusage import ResourceTracker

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


def resolve_panel_config() -> tuple[str, str]:
    """Panel values only come from /setpanel; .env keys remain as a legacy fallback."""
    assert STORE
    url, api_key = STORE.panel_config()
    if not url:
        url = os.environ.get('PG_BASE_URL', '')
    if not api_key:
        api_key = os.environ.get('PG_API_KEY', '')
    if 'REPLACE' in api_key.upper() or 'example.com' in url.lower():
        log.warning('Ignoring placeholder panel values; configure them with /setpanel')
        if 'REPLACE' in api_key.upper():
            api_key = ''
        if 'example.com' in url.lower():
            url = ''
    return (url, api_key)


def build_panel() -> PasarGuard | None:
    url, api_key = resolve_panel_config()
    if not url or not api_key:
        return None
    try:
        return PasarGuard(url, api_key)
    except Exception as exc:
        log.error('Panel configuration rejected: %s', exc)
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
            except (httpx.HTTPError, ValueError, TimeoutError):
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


def menu():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton('📊 وضعیت', callback_data='status'), InlineKeyboardButton('🔎 بررسی الان', callback_data='check'), InlineKeyboardButton('💻 منابع', callback_data='resources')],
        [InlineKeyboardButton('⏱ ۶۰ ثانیه', callback_data='interval:60'), InlineKeyboardButton('⏱ ۱۲۰ ثانیه', callback_data='interval:120'), InlineKeyboardButton('⏱ ۳۰۰ ثانیه', callback_data='interval:300')],
        [InlineKeyboardButton('پنجره ۲ دقیقه', callback_data='window:120'), InlineKeyboardButton('پنجره ۵ دقیقه', callback_data='window:300')],
        [InlineKeyboardButton('سقف ۱', callback_data='limit:1'), InlineKeyboardButton('سقف ۲', callback_data='limit:2'), InlineKeyboardButton('سقف ۳', callback_data='limit:3')],
        [InlineKeyboardButton('⏸ توقف خودکار', callback_data='pause'), InlineKeyboardButton('▶️ ادامه', callback_data='resume')],
        [InlineKeyboardButton('⚙️ راهنمای تنظیمات', callback_data='help')]
    ])


def current_status() -> str:
    assert STORE and MONITOR
    s = STORE
    mode = '🧪 آزمایشی (بدون قطع)' if s.number('dry_run') else '🔴 فعال (قطع خودکار)'
    return (f'🛡 وضعیت PasarGuard IP Guard\n'
            f'حالت: {mode}\n'
            f'اسکن خودکار: {"⏸ متوقف" if s.number("paused") else "✅ روشن"}\n'
            f'فاصله بررسی: {s.number("interval")} ثانیه\n'
            f'بازه جمع‌آوری IP: {s.number("window")} ثانیه\n'
            f'حد پیش‌فرض: {s.number("limit")} IP یکتا\n'
            f'تأیید تخلف: {s.number("consecutive")} بررسی متوالی\n'
            f'استثناها: {len(s.exemptions())}\n'
            f'حدهای اختصاصی: {len(s.limits())}\n'
            f'مسدودشده توسط بات: {len(s.blocks())}\n\n'
            f'آخرین اجرا:\n{MONITOR.last.text()}\n\n'
            f'{RESOURCES.summary()}')


HELP = '''دستورات مدیریت (فقط در پیام خصوصی ادمین):
/status یا /details  وضعیت و آخرین نتیجه
/ping              بررسی پاسخ‌گویی بات بدون درخواست به پنل
/check             بررسی فوری
/limit 2           سقف پیش‌فرض IPهای یکتا (۱ تا ۲۰)
/interval 60       فاصله اسکن + بازه جمع‌آوری را با هم روی ۶۰ ثانیه تنظیم می‌کند (۳۰ تا ۳۶۰۰)
/window 120       تنظیم مستقل بازه برای حالت پیشرفته؛ با /interval بعدی دوباره همگام می‌شود
/consecutive 2     تعداد بررسی متوالی قبل از قطع (۱ تا ۵)
/mode dry          فقط گزارش؛ بدون قطع کاربر
/mode live         فعال‌سازی قطع خودکار (با مسئولیت مدیر)
/pause             متوقف‌کردن اسکن‌های زمان‌بندی‌شده
/resume            فعال‌کردن اسکن زمان‌بندی‌شده
/override username 3   سقف اختصاصی کاربر
/unoverride username    حذف سقف اختصاصی
/exempt username   مستثنی‌کردن کاربر
/unexempt username  حذف استثنا
/exceptions        نمایش استثناها و حدود اختصاصی
/user username     IPهای الان و IPهای ثبت‌شده در بازه برای یک کاربر
/blocks            فهرست اکانت‌هایی که بات قطع کرده
/enable username   فعال‌سازی مجدد فقط کاربری که بات قطع کرده

 /resources         نمایش مصرف RAM و CPU بات (آخرین بررسی + میانگین بررسی‌های اخیر)
                    بعد از هر /check همین اعداد به نتیجه بررسی اضافه میشود

 /panel             نمایش تنظیمات فعلی پنل
 /setpanel url key  ذخیره آدرس و کلید پنل در دیتابیس بات

 نکته: /interval 360 فقط فاصله و بازه شمارش را هر دو ۳۶۰ می‌کند؛ به معنی خواندن تاریخچهٔ واقعی ۳۶۰ ثانیه گذشته از Xray نیست. بات فقط IPهای دیده‌شده در اسکن‌ها را به خاطر می‌سپارد و اتصال بین دو اسکن ممکن است ثبت نشود. برای پوشش بهتر ابتدا /interval 60 و سپس /window 360 را بفرستید، یا ثبت لاگ سمت نود راه‌اندازی کنید. پیش از live روی یک حساب آزمایشی تست کنید.''' 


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


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await reply(update, 'مدیریت محافظ IP پاسارگارد\n\n' + current_status(), menu())


async def ping(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await reply(update, '✅ بات روشن و پاسخ‌گو است. /status برای نتیجه اسکن.')


async def status(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await reply(update, current_status(), menu())


async def resources_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await reply(update, RESOURCES.report(), menu())


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await reply(update, HELP, menu())


async def notify_admins(app: Application, message: str):
    async def one(chat_id):
        try:
            await app.bot.send_message(chat_id=chat_id, text=message[:3900])
        except Exception:
            log.exception('Telegram notification failed for an admin')
    await asyncio.gather(*(one(admin_id) for admin_id in ADMIN_IDS))


async def perform_check(app: Application) -> str:
    assert MONITOR
    mark = RESOURCES.start()
    result = await MONITOR.check()
    sample = RESOURCES.finish(mark)
    return result.text() + '\n\n' + RESOURCES.activity_text(sample)


async def check_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        await reply(update, '⏳ بررسی کاربران شروع شد؛ نتیجه بعد از پایان ارسال می‌شود.')
        await reply(update, await perform_check(context.application))


async def scheduled(context: ContextTypes.DEFAULT_TYPE):
    assert STORE
    if STORE.number('paused'):
        return
    if PANEL is None:
        log.info('scheduled scan skipped: panel is not configured yet')
        return
    try:
        summary = await perform_check(context.application)
        log.info('scheduled scan: %s', summary.replace('\n', ' | '))
    except Exception:
        log.exception('Unexpected scanner failure')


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
        confirmation = (f'✅ فاصله بررسی = {number} ثانیه\n'
                        f'✅ بازه شمارش IP = {number} ثانیه\n'
                        '⚠️ فقط نمونه‌های مشاهده‌شده در اسکن‌ها در تاریخچه ثبت می‌شوند.')
    else:
        STORE.set(key, number)
        if key in ('limit', 'window', 'consecutive'):
            STORE.clear_all_strikes()
        confirmation = f'✅ {key} = {number}'
    await reply(update, confirmation + '\n\n' + current_status(), menu())


async def limit_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    try:
        await change_setting(update, context, 'limit', context.args[0])
    except (IndexError, ValueError) as exc:
        await reply(update, str(exc) or 'نمونه: /limit 2')


async def interval_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    try:
        await change_setting(update, context, 'interval', context.args[0])
    except (IndexError, ValueError) as exc:
        await reply(update, str(exc) or 'نمونه: /interval 120')


async def window_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    try:
        await change_setting(update, context, 'window', context.args[0])
    except (IndexError, ValueError) as exc:
        await reply(update, str(exc) or 'نمونه: /window 120')


async def consecutive_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    try:
        await change_setting(update, context, 'consecutive', context.args[0])
    except (IndexError, ValueError) as exc:
        await reply(update, str(exc) or 'نمونه: /consecutive 2')


async def mode_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    if context.args == ['dry']:
        STORE.set('dry_run', 1)
        await reply(update, '🧪 حالت آزمایشی فعال شد. هیچ کاربری خودکار قطع نمی‌شود.')
    elif context.args == ['live']:
        # Never convert confirmations collected during DRY mode into an
        # immediate disable on the first LIVE scan.
        if STORE.number('dry_run'):
            STORE.clear_all_strikes()
        STORE.set('dry_run', 0)
        await reply(update, '🔴 قطع خودکار فعال شد. شمارنده تخلف‌های قبلی صفر شد؛ تأیید تخلف از ابتدا شروع می‌شود.')
    else:
        await reply(update, 'نمونه: /mode dry یا /mode live')


async def pause(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        STORE.set('paused', 1)
        await reply(update, '⏸ اسکن زمان‌بندی‌شده متوقف شد. /check هنوز کار می‌کند.')


async def resume(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if authorized(update):
        STORE.set('paused', 0)
        await reply(update, '▶️ اسکن زمان‌بندی‌شده فعال شد.')


async def exempt_command(update: Update, context: ContextTypes.DEFAULT_TYPE, active: bool):
    if not authorized(update): return
    try:
        name = arg_username(context.args[0])
        STORE.exempt(name, active)
        await reply(update, f'✅ {name} {"مستثنی شد" if active else "از استثنا خارج شد"}.')
    except (IndexError, ValueError) as exc:
        await reply(update, str(exc) or 'نمونه: /exempt username')


async def override_command(update: Update, context: ContextTypes.DEFAULT_TYPE, clear: bool):
    if not authorized(update): return
    try:
        name = arg_username(context.args[0])
        value = None if clear else positive(context.args[1], 1, 20)
        STORE.set_limit(name, value)
        await reply(update, f'✅ سقف IP اختصاصی {name}: {"حذف شد" if clear else value}')
    except (IndexError, ValueError) as exc:
        await reply(update, str(exc) or 'نمونه: /override username 3')


async def exceptions_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    excs = sorted(STORE.exemptions())
    overrides = STORE.limits()
    text = 'کاربران مستثنی:\n' + ('\n'.join(excs[:50]) if excs else '—')
    text += '\n\nسقف اختصاصی:\n' + ('\n'.join(f'{name}: {limit}' for name, limit in sorted(overrides.items())[:50]) if overrides else '—')
    await reply(update, text)


async def one_user(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    if PANEL is None:
        await reply(update, PANEL_NOT_CONFIGURED)
        return
    try:
        name = arg_username(context.args[0])
        u = await PANEL.user(name)
        ips, nodes = await PANEL.online_ips(u['id'])
        limit = STORE.limits().get(name, STORE.number('limit'))
        window = STORE.number('window')
        history = STORE.observed_ips(u['id'], window)
        await reply(update, f'کاربر: {name}\nوضعیت: {u.get("status")}\n'
                    f'IPهای همین لحظه: {len(ips)}\n'
                    f'IPهای ثبت‌شده در {window} ثانیه اخیر: {len(history)} / {limit}\n'
                    f'نودهای گزارش‌دهنده: {nodes}\n'
                    + ('\n'.join(sorted(history)[:80]) if history else 'هنوز IP معتبری در بازه ثبت نشده است.'))
    except (IndexError, ValueError, KeyError) as exc:
        await reply(update, str(exc) or 'نمونه: /user username')
    except Exception as exc:
        await reply(update, f'خطای API: {str(exc)[:220]}')


async def blocks_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    records = STORE.blocks()
    text = f'کاربران قطع‌شده توسط بات: {len(records)}\n' + '\n'.join(f'{r["username"]} - {r["blocked_at"]}' for r in records[:60])
    await reply(update, text)


async def panel_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    assert STORE
    url, api_key = STORE.panel_config()
    masked_key = api_key[:4] + '*' * max(0, len(api_key) - 8) + api_key[-4:] if api_key else '(تنظیم نشده)'
    await reply(update, f'آدرس پنل: {url or "(تنظیم نشده)"}\nکلید API: {masked_key}')


async def setpanel_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    global PANEL, MONITOR
    try:
        if len(context.args) < 2:
            await reply(update, 'نمونه: /setpanel https://panel.example.com pg_key_xxx')
            return
        url = context.args[0].rstrip("/")
        api_key = context.args[1]
        if not (url.startswith("https://") or url.startswith("http://localhost") or url.startswith("http://127.0.0.1")):
            await reply(update, 'آدرس باید با https:// شروع شود (یا http://localhost برای تست).')
            return
        STORE.set_panel_config(url, api_key)
        previous = PANEL
        PANEL = PasarGuard(url, api_key)
        if previous is not None:
            await previous.close()

        async def notifier(text: str):
            await notify_admins(context.application, text)
        MONITOR = Monitor(PANEL, STORE, notifier)
        await reply(update, '✅ تنظیمات پنل ذخیره شد و بات با پنل جدید به‌روزرسانی شد.\nاسکن زمانبندیشده از همین حالا فعال است؛ /check برای بررسی فوری.')
    except Exception as exc:
        await reply(update, f'خطا: {str(exc)[:220]}')


async def enable_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    try:
        name = arg_username(context.args[0])
        await reply(update, await MONITOR.enable_blocked(name))
    except (IndexError, ValueError) as exc:
        await reply(update, str(exc) or 'نمونه: /enable username')
    except Exception as exc:
        await reply(update, f'فعال‌سازی ناموفق: {str(exc)[:220]}')


async def callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not authorized(update): return
    # A callback must be acknowledged promptly, before API scans (40s+).
    try:
        await update.callback_query.answer()
    except BadRequest as exc:
        log.warning('Stale Telegram callback: %s', exc)
    code = update.callback_query.data or ''
    if code == 'status':
        await status(update, context)
    elif code == 'check':
        await check_command(update, context)
    elif code == 'help':
        await help_command(update, context)
    elif code == 'resources':
        await resources_command(update, context)
    elif code == 'pause':
        await pause(update, context)
    elif code == 'resume':
        await resume(update, context)
    elif code.startswith('limit:'):
        try: await change_setting(update, context, 'limit', code.split(':', 1)[1])
        except ValueError: await reply(update, 'عدد معتبر نیست.')
    elif code.startswith('interval:'):
        try: await change_setting(update, context, 'interval', code.split(':', 1)[1])
        except ValueError: await reply(update, 'عدد معتبر نیست.')
    elif code.startswith('window:'):
        try: await change_setting(update, context, 'window', code.split(':', 1)[1])
        except ValueError: await reply(update, 'عدد معتبر نیست.')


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


def main():
    global STORE, PANEL, MONITOR
    if not TOKEN or not ADMIN_IDS:
        raise SystemExit('Configure TELEGRAM_BOT_TOKEN and TELEGRAM_ADMIN_IDS in .env')
    STORE = Store(os.environ.get('GUARD_DB', str(Path(__file__).resolve().parent / 'data' / 'guard.sqlite3')))
    PANEL = build_panel()
    builder = Application.builder().token(TOKEN).post_init(post_init).post_shutdown(post_shutdown)
    app = builder.build()

    async def notifier(text: str):
        await notify_admins(app, text)

    MONITOR = Monitor(PANEL, STORE, notifier)
    commands = {
        'start': start, 'help': help_command, 'ping': ping, 'status': status, 'details': status,
        'check': check_command, 'limit': limit_command, 'interval': interval_command,
        'window': window_command,
        'consecutive': consecutive_command, 'mode': mode_command, 'pause': pause,
        'resume': resume, 'exceptions': exceptions_command, 'user': one_user,
        'blocks': blocks_command, 'enable': enable_command,
        'panel': panel_command,
        'setpanel': setpanel_command,
        'resources': resources_command,
    }
    for name, handler in commands.items():
        app.add_handler(CommandHandler(name, handler))
    app.add_handler(CommandHandler('exempt', lambda u, c: exempt_command(u, c, True)))
    app.add_handler(CommandHandler('unexempt', lambda u, c: exempt_command(u, c, False)))
    app.add_handler(CommandHandler('override', lambda u, c: override_command(u, c, False)))
    app.add_handler(CommandHandler('unoverride', lambda u, c: override_command(u, c, True)))
    app.add_handler(CommandHandler('panel', panel_command))
    app.add_handler(CommandHandler('setpanel', setpanel_command))
    app.add_handler(CallbackQueryHandler(callback))

    async def handle_error(update: object, context: ContextTypes.DEFAULT_TYPE):
        log.error('Telegram handler failure: %r', context.error, exc_info=context.error)
    app.add_error_handler(handle_error)
    log.info('Starting Telegram guard in polling mode')
    app.run_polling(drop_pending_updates=True, allowed_updates=['message', 'callback_query'])


if __name__ == '__main__':
    main()
