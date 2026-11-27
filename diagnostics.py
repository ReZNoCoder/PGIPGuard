"""Safe diagnostics shared by panel requests, scans, and Telegram commands."""
from __future__ import annotations

import errno
import logging
import re
import socket
import sqlite3
import ssl
import traceback
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx
from telegram.error import Forbidden, InvalidToken, NetworkError, RetryAfter, TimedOut


class PanelError(RuntimeError):
    pass


class PanelResponseError(PanelError):
    pass


class PanelConfigError(ValueError):
    pass


class PanelHTTPError(PanelError):
    def __init__(self, method: str, path: str, status: int, response: httpx.Response | None = None):
        super().__init__(f"PasarGuard {method} {path} HTTP {status}")
        self.status = status
        self.path = path
        self.detail = ''
        self.node_failure = False
        if response is not None:
            self.detail, self.node_failure = response_detail(response)


SCOPES = re.compile(r'\b(?:users|nodes)[.:](?:read|update|stats|list|write|create|delete)\b', re.I)
PERMISSION_HINT = re.compile(r'\b(?:missing|required|requires|insufficient permissions?|permission denied)\b', re.I)
NODE_FAILURES = {'node_connection_failed', 'node_unreachable', 'node_offline'}


def response_detail(response: httpx.Response) -> tuple[str, bool]:
    if response.status_code == 429:
        delay = response.headers.get('retry-after', '')
        if re.fullmatch(r'[0-9]{1,8}', delay):
            return f'زمان انتظار اعلام‌شده: {delay} ثانیه', False
    if len(response.content) > 16384:
        return '', False
    try:
        body = response.json()
    except ValueError:
        return '', False
    if not isinstance(body, dict):
        return '', False
    detail = body.get('detail')
    if isinstance(detail, str):
        known_detail = {
            401: {
                'incorrect username or password': 'پنل نام کاربری یا رمز عبور مدیر را نپذیرفت.',
                'invalid api key': 'پنل کلید API را نامعتبر اعلام کرد.',
                'api key expired': 'پنل انقضای کلید API را اعلام کرد.',
                'expired api key': 'پنل انقضای کلید API را اعلام کرد.',
            },
            404: {
                'user not found': 'پنل اعلام کرد که کاربر وجود ندارد.',
                'node not found': 'پنل اعلام کرد که نود وجود ندارد.',
            },
        }.get(response.status_code, {}).get(detail.strip().lower())
        if known_detail:
            return known_detail, False
    fields = (body, detail) if isinstance(detail, dict) else (body,)
    for field in fields:
        code = field.get('code')
        if isinstance(code, str) and code in NODE_FAILURES:
            return f'کد پاسخ نود: {code}', True
    if response.status_code == 403:
        scopes = set()
        for field in fields:
            for key in ('missing_permission', 'required_permission', 'missing_permissions',
                        'required_permissions', 'permission', 'scope'):
                value = field.get(key)
                values = value if isinstance(value, list) else [value]
                scopes.update(item for item in values if isinstance(item, str) and SCOPES.fullmatch(item))
            for key in ('detail', 'message', 'error'):
                value = field.get(key)
                if isinstance(value, str) and PERMISSION_HINT.search(value):
                    scopes.update(SCOPES.findall(value))
        if scopes:
            return 'مجوز اعلام‌شده از سوی پنل: ' + '، '.join(sorted(scopes)[:8]), False
    return '', False


@dataclass(frozen=True)
class Failure:
    kind: str
    reason: str
    stage: str
    advice: str
    time: str
    code: int | str | None = None
    detail: str = ''

    @property
    def signature(self):
        detail = '' if self.kind in ('rate_limit', 'telegram_rate_limit') else self.detail
        return self.kind, self.stage, self.code, detail


def exception_chain(exc: BaseException):
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        yield exc
        exc = exc.__cause__ or exc.__context__


def diagnose(exc: BaseException, stage: str) -> Failure:
    chain = tuple(exception_chain(exc))
    now = datetime.now(timezone.utc).isoformat(timespec='seconds')

    def result(kind, reason, advice, code=None, detail=''):
        return Failure(kind, reason, stage, advice, now, code, detail)

    for cause in chain:
        if isinstance(cause, PanelConfigError):
            reasons = {
                'url': 'آدرس پنل معتبر نیست.',
                'https': 'آدرس پنل از HTTPS استفاده نمی‌کند. HTTP فقط برای تست محلی مجاز است.',
                'key': 'کلید API خالی است یا نویسهٔ نامعتبر دارد.',
                'credentials': 'نام کاربری یا رمز عبور مدیر خالی است یا نویسهٔ نامعتبر دارد.',
            }
            return result('configuration', reasons.get(str(cause), 'تنظیمات پنل معتبر نیست.'),
                          'نشانی HTTPS و مشخصات ورود مدیر را با /setpanel وارد کنید.')
        if isinstance(cause, PanelHTTPError):
            status = cause.status
            if cause.node_failure:
                return result('node', 'پنل خطای اتصال یا دسترسی به نود را گزارش کرد.',
                              'وضعیت نود و اتصال آن به پنل را بررسی کنید.', status, cause.detail)
            if status == 404 and cause.path == '/api/admin/token':
                return result('not_found', 'مسیر ورود مدیر در نشانی پنل پیدا نشد.',
                              'با /setpanel نشانی پایهٔ HTTPS را وارد کنید و مسیر /api/admin/token را در پنل یا پراکسی بررسی کنید.',
                              status, cause.detail)
            known = {
                401: ('auth', 'پنل اطلاعات احراز هویت را نپذیرفت.',
                      'نام کاربری، رمز عبور و وضعیت حساب مدیر را بررسی کنید و در صورت نیاز /setpanel را دوباره اجرا کنید.'),
                403: ('forbidden', 'پنل اجازهٔ انجام این درخواست را نداد.',
                      'نقش حساب مدیر و دسترسی آن به کاربر یا نود موردنظر را بررسی کنید.'),
                404: ('not_found', 'پنل مسیر یا منبع درخواستی را پیدا نکرد.',
                      'آدرس پایه، نام کاربر و سازگاری نسخهٔ API پنل را بررسی کنید.'),
                429: ('rate_limit', 'سقف تعداد درخواست‌های API رد شد.',
                      'تا پایان محدودیت صبر کنید. اگر تکرار شد، فاصلهٔ بررسی‌ها را بیشتر کنید.'),
            }
            if status in known:
                return result(*known[status], status, cause.detail)
            if 500 <= status < 600:
                return result('server', 'پنل پاسارگارد خطای سرور برگرداند.',
                              'وضعیت سرویس، وابستگی‌ها و لاگ سرور پنل را بررسی کنید.', status, cause.detail)
            return result('http', 'پنل پاسخ HTTP ناموفق برگرداند. علت دقیق مشخص نیست.',
                          'کد HTTP و مرحلهٔ درخواست را با لاگ پنل تطبیق دهید.', status)
    for cause in chain:
        if isinstance(cause, sqlite3.Error):
            code = getattr(cause, 'sqlite_errorname', None)
            if not isinstance(code, str) or not re.fullmatch(r'SQLITE_[A-Z0-9_]+', code):
                code = None
            sqlite_message = str(cause).lower()
            if code in ('SQLITE_BUSY', 'SQLITE_LOCKED') or sqlite_message == 'database is locked':
                reason = 'دیتابیس SQLite قفل است.'
                advice = 'بررسی کنید بیش از یک فرایند بات هم‌زمان از این دیتابیس استفاده نکند.'
            elif code == 'SQLITE_FULL' or sqlite_message == 'database or disk is full':
                reason = 'فضای قابل استفادهٔ SQLite یا دیسک پر است.'
                advice = 'فضای خالی دیسک و محدودیت فضای کاربر سرویس را بررسی کنید.'
            else:
                reason = 'عملیات SQLite ناموفق بود.'
                advice = 'مسیر GUARD_DB، دسترسی حساب سرویس، فضای دیسک و سلامت SQLite را بررسی کنید.'
            return result('database', reason, advice, code)
        if isinstance(cause, (InvalidToken, Forbidden, RetryAfter)):
            if isinstance(cause, InvalidToken):
                return result('telegram_auth', 'تلگرام اعتبار بات را نپذیرفت.',
                              'توکن بات را در BotFather و تنظیمات سرویس بررسی کنید.')
            if isinstance(cause, Forbidden):
                return result('telegram_forbidden', 'تلگرام اجازهٔ انجام درخواست را نداد.',
                              'بررسی کنید مدیر بات را شروع کرده و آن را مسدود نکرده باشد.')
            delay = cause.retry_after
            if not isinstance(delay, int):
                delay = int(delay.total_seconds())
            return result('telegram_rate_limit', 'تلگرام تعداد درخواست‌ها را محدود کرد.',
                          'پیش از تلاش مجدد صبر کنید.', detail=f'زمان انتظار اعلام‌شده: {delay} ثانیه')
    for cause in reversed(chain):
        if isinstance(cause, ssl.SSLCertVerificationError):
            return result('tls_certificate', 'تأیید گواهی TLS ناموفق بود.',
                          'دامنه، اعتبار و زنجیرهٔ گواهی و ساعت سیستم را بررسی کنید.',
                          getattr(cause, 'verify_code', None))
        if isinstance(cause, ssl.SSLError):
            return result('tls', 'برقراری ارتباط TLS ناموفق بود.',
                          'پیکربندی HTTPS و گواهی سرور مقصد را بررسی کنید.')
        if isinstance(cause, socket.gaierror):
            return result('dns', 'نام میزبان در DNS پیدا نشد یا پاسخ DNS ناموفق بود.',
                          'نام میزبان و تنظیمات DNS سرور بات را بررسی کنید.', cause.errno)
        if isinstance(cause, ConnectionRefusedError) or (
                isinstance(cause, OSError) and cause.errno in (errno.ECONNREFUSED, 10061)):
            return result('refused', 'سرور مقصد اتصال را نپذیرفت.',
                          'فعال بودن سرویس مقصد، پورت و قواعد فایروال را بررسی کنید.', cause.errno)
        if isinstance(cause, (httpx.TimeoutException, TimeoutError, TimedOut)):
            return result('timeout', 'مهلت برقراری اتصال یا دریافت پاسخ تمام شد.',
                          'دسترسی شبکه و زمان پاسخ سرویس مقصد را بررسی کنید.')
    for cause in chain:
        if isinstance(cause, (PanelResponseError, httpx.DecodingError)):
            reasons = {
                'invalid_json': 'بدنهٔ پاسخ پنل JSON معتبر نبود.',
                'invalid_access_token': 'پاسخ ورود مدیر توکن دسترسی معتبر نداشت.',
                'unknown_panel_version': 'پاسخ پنل نسخهٔ سازگار برای انتخاب مسیر دریافت IP را مشخص نکرد.',
                'non_object': 'پنل به‌جای شیء JSON، داده‌ای با ساختار دیگر برگرداند.',
                'invalid_user_list': 'ساختار فهرست یا شناسهٔ کاربران در پاسخ پنل معتبر نبود.',
                'invalid_pagination': 'تعداد کاربران در صفحهٔ پاسخ با اندازهٔ درخواستی سازگار نبود.',
                'incomplete_pagination': 'صفحه‌بندی فهرست کاربران کامل نشد.',
                'duplicate_users': 'شناسهٔ تکراری در فهرست کاربران پنل دیده شد.',
                'invalid_node_stats': 'ساختار یا مقادیر گزارش IP نود معتبر نبود.',
                'identity_mismatch': 'شناسهٔ کاربرِ برگشتی با شناسهٔ مورد انتظار یکسان نبود.',
                'unconfirmed_status': 'پنل تغییر وضعیت درخواستی کاربر را تأیید نکرد.',
            }
            reason = reasons.get(str(cause), 'پاسخ API برای این مرحله معتبر یا قابل تأیید نبود.')
            return result('invalid_response', reason,
                          'نسخه و سازگاری API را بررسی کنید و این مرحله را با لاگ پنل تطبیق دهید.')
    if any(isinstance(cause, (httpx.TransportError, NetworkError)) for cause in chain):
        return result('network', 'درخواست شبکه ناموفق بود و علت دقیق مشخص نیست.',
                      'دسترسی سرور بات به مقصد و لاگ هر دو سرویس را بررسی کنید.',
                      detail=type(chain[-1]).__name__)
    return result('unknown', 'علت دقیق خطای داخلی مشخص نیست.',
                  'زمان و مرحلهٔ خطا را با لاگ سرویس PGIPGuard تطبیق دهید.',
                  detail=type(chain[-1]).__name__)


def trace_lines(exc: BaseException) -> str:
    lines = []
    for cause in exception_chain(exc):
        lines.append(type(cause).__name__)
        for frame in traceback.extract_tb(cause.__traceback__):
            lines.append(f'  {frame.filename}:{frame.lineno} in {frame.name}')
    # Exception messages, request objects, response bodies and locals may contain credentials.
    return '\n'.join(lines)


def record_failure(logger: logging.Logger, exc: BaseException, stage: str) -> Failure:
    failure = diagnose(exc, stage)
    logger.error('%s %s [%s] code=%s reason=%s detail=%s\n%s', failure.time, failure.stage, failure.kind,
                 failure.code, failure.reason, failure.detail, trace_lines(exc))
    return failure


class LibraryLogFilter(logging.Filter):
    """Keep library failures without forwarding untrusted exceptions or request payloads."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not record.name.startswith(('telegram', 'httpx', 'httpcore', 'apscheduler', 'asyncio')):
            return True
        if record.levelno < logging.WARNING and not record.exc_info:
            return True
        exc = record.exc_info[1] if record.exc_info else None
        if exc is None:
            args = record.args.values() if isinstance(record.args, dict) else record.args or ()
            exc = next((arg for arg in args if isinstance(arg, BaseException)), None)
        message = f'{record.name}: {record.funcName}:{record.lineno}'
        if exc is not None:
            failure = diagnose(exc, record.funcName)
            message += (f' [{failure.kind}] code={failure.code} reason={failure.reason}'
                        f' detail={failure.detail}\n{trace_lines(exc)}')
        record.msg, record.args = message, ()
        record.exc_info = record.exc_text = record.stack_info = None
        return True
