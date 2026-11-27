"""PasarGuard IP monitoring engine. All write operations are gated by dry_run."""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import ipaddress
import json
import logging
import re
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable
from urllib.parse import quote

import httpx
from diagnostics import Failure, PanelConfigError, PanelError, PanelHTTPError, PanelResponseError, record_failure

log = logging.getLogger(__name__)

DEFAULTS = {
    "limit": "2",              # globally allowed distinct online IPs
    "interval": "120",        # seconds between scans (upgrade keeps existing config)
    "window": "120",          # rolling observation window in seconds
    "consecutive": "2",       # consecutive violating checks before action
    "dry_run": "1",           # MUST start in report-only mode
    "paused": "0",            # stop automated inspection
}


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    """Small persistent state; use from a single asyncio event loop."""

    def __init__(self, path: str):
        self.path = str(Path(path).expanduser().resolve())
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS exemptions (username TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS limits (username TEXT PRIMARY KEY, ip_limit INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS strikes (
                    user_id INTEGER PRIMARY KEY, username TEXT NOT NULL,
                    hits INTEGER NOT NULL, reported INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS blocks (
                    user_id INTEGER PRIMARY KEY, username TEXT NOT NULL,
                    blocked_at TEXT NOT NULL, ips TEXT NOT NULL, ip_limit INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ip_observations (
                    user_id INTEGER NOT NULL,
                    ip TEXT NOT NULL,
                    last_seen REAL NOT NULL,
                    PRIMARY KEY (user_id, ip)
                );
                CREATE INDEX IF NOT EXISTS ip_observations_age
                    ON ip_observations(last_seen);
            """)
            # First upgrade from the old snapshot-only version changes the
            # enforcement meaning. Force a one-time dry-run reset for safety.
            existing = db.execute("SELECT COUNT(*) FROM settings").fetchone()[0]
            for k, v in DEFAULTS.items():
                db.execute("INSERT OR IGNORE INTO settings(key,value) VALUES (?,?)", (k, v))
            # Both legacy and rolling-window installations should start this
            # major upgrade safely: preserve limits/blocks/observations but
            # clear strikes and require operator to re-enable enforcement.
            has_v3 = db.execute("SELECT 1 FROM settings WHERE key='upgrade_v3'").fetchone()
            if not has_v3:
                if existing:
                    db.execute("UPDATE settings SET value='1' WHERE key='dry_run'")
                    db.execute("DELETE FROM strikes")
                    log.warning("Upgrade v3: switched to DRY mode and cleared previous strikes")
                db.execute("INSERT INTO settings(key,value) VALUES ('upgrade_v3','1')")

    @contextmanager
    def db(self):
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def value(self, key: str) -> str:
        with self.db() as db:
            r = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return str(r["value"]) if r else DEFAULTS[key]

    def number(self, key: str) -> int:
        return int(self.value(key))

    def set(self, key: str, value: int | str):
        if key not in DEFAULTS:
            raise ValueError("Unknown setting")
        with self.db() as db:
            db.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))

    def set_scan_period(self, seconds: int):
        """Set schedule interval and lookback window to the same duration.

        Keep the two settings in one SQLite transaction so there can be no
        partial update. Invalidate previous violation confirmations because
        the interpretation of the accumulated observations may have changed.
        """
        if not 30 <= seconds <= 3600:
            raise ValueError('scan period must be 30..3600 seconds')
        with self.db() as db:
            for key in ('interval', 'window'):
                db.execute("""INSERT INTO settings(key,value) VALUES(?,?)
                    ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
                    (key, str(seconds)))
            db.execute('DELETE FROM strikes')

    def exempt(self, username: str, active: bool):
        with self.db() as db:
            if active:
                db.execute("INSERT OR IGNORE INTO exemptions(username) VALUES (?)", (username,))
                db.execute("DELETE FROM strikes WHERE username=?", (username,))
            else:
                db.execute("DELETE FROM exemptions WHERE username=?", (username,))

    def exemptions(self) -> set[str]:
        with self.db() as db:
            return {r[0] for r in db.execute("SELECT username FROM exemptions")}

    def set_limit(self, username: str, value: int | None):
        with self.db() as db:
            if value is None:
                db.execute("DELETE FROM limits WHERE username=?", (username,))
            else:
                db.execute("INSERT INTO limits(username,ip_limit) VALUES(?,?) ON CONFLICT(username) DO UPDATE SET ip_limit=excluded.ip_limit", (username, value))
            db.execute("DELETE FROM strikes WHERE username=?", (username,))

    def limits(self) -> dict[str, int]:
        with self.db() as db:
            return {r[0]: r[1] for r in db.execute("SELECT username,ip_limit FROM limits")}

    def strike(self, uid: int) -> tuple[int, bool]:
        with self.db() as db:
            row = db.execute("SELECT hits,reported FROM strikes WHERE user_id=?", (uid,)).fetchone()
        return (int(row[0]), bool(row[1])) if row else (0, False)

    def set_strike(self, uid: int, username: str, hits: int, reported: bool):
        with self.db() as db:
            db.execute("INSERT INTO strikes(user_id,username,hits,reported) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET username=excluded.username,hits=excluded.hits,reported=excluded.reported", (uid, username, hits, int(reported)))

    def clear_strike(self, uid: int):
        with self.db() as db:
            db.execute("DELETE FROM strikes WHERE user_id=?", (uid,))

    def clear_all_strikes(self):
        """Use on mode/limit/window/threshold changes to avoid stale confirmations."""
        with self.db() as db:
            db.execute("DELETE FROM strikes")

    def panel_config(self) -> tuple[str, str, str, str]:
        keys = ("panel_url", "panel_username", "panel_password", "panel_api_key")
        with self.db() as db:
            values = dict(db.execute("SELECT key,value FROM settings WHERE key IN (?,?,?,?)", keys))
        return (values.get("panel_url", ""), values.get("panel_username", ""),
                values.get("panel_password", ""), values.get("panel_api_key", ""))

    def set_panel_config(self, url: str, username: str, password: str):
        Path(self.path).chmod(0o600)
        with self.db() as db:
            db.executemany("INSERT INTO settings(key,value) VALUES (?,?) "
                           "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                           (("panel_url", url), ("panel_username", username), ("panel_password", password)))
            db.execute("DELETE FROM settings WHERE key='panel_api_key'")

    def prune_observations(self, older_than: float):
        """Prevent the SQLite observations table growing without bound."""
        with self.db() as db:
            db.execute("DELETE FROM ip_observations WHERE last_seen <= ?", (older_than,))

    def observe(self, uid: int, ips: set[str], window: int, *, timestamp: float | None = None) -> set[str]:
        """Persist IPs actually observed by a scan; return last-window unique IPs.

        Empty input does not imply a previous IP is still connected. Only an
        actual positive current sample can trigger disable in Monitor.check.
        """
        timestamp = time.time() if timestamp is None else timestamp
        cutoff = timestamp - window
        with self.db() as db:
            db.executemany("""INSERT INTO ip_observations (user_id, ip, last_seen)
                VALUES (?, ?, ?) ON CONFLICT(user_id, ip)
                DO UPDATE SET last_seen = excluded.last_seen""",
                ((uid, ip, timestamp) for ip in ips))
            rows = db.execute("""SELECT ip FROM ip_observations
                WHERE user_id = ? AND last_seen > ?""", (uid, cutoff)).fetchall()
        return {r[0] for r in rows}

    def observed_ips(self, uid: int, window: int, *, timestamp: float | None = None) -> set[str]:
        timestamp = time.time() if timestamp is None else timestamp
        with self.db() as db:
            rows = db.execute("""SELECT ip FROM ip_observations
                WHERE user_id = ? AND last_seen > ?""", (uid, timestamp - window)).fetchall()
        return {r[0] for r in rows}

    def clear_observations(self, uid: int):
        with self.db() as db:
            db.execute("DELETE FROM ip_observations WHERE user_id = ?", (uid,))

    def was_blocked(self, uid: int) -> bool:
        with self.db() as db:
            return db.execute("SELECT 1 FROM blocks WHERE user_id=?", (uid,)).fetchone() is not None

    def block(self, uid: int, username: str, ips: set[str], limit: int):
        with self.db() as db:
            db.execute("INSERT OR REPLACE INTO blocks VALUES (?,?,?,?,?)", (uid, username, now_utc(), json.dumps(sorted(ips)), limit))
            db.execute("DELETE FROM strikes WHERE user_id=?", (uid,))
            db.execute("DELETE FROM ip_observations WHERE user_id=?", (uid,))

    def blocks(self) -> list[dict]:
        with self.db() as db:
            return [dict(r) for r in db.execute("SELECT * FROM blocks ORDER BY blocked_at DESC")]

    def blocked_user(self, username: str) -> dict | None:
        with self.db() as db:
            row = db.execute("SELECT * FROM blocks WHERE username=?", (username,)).fetchone()
        return dict(row) if row else None

    def unblock(self, uid: int):
        with self.db() as db:
            db.execute("DELETE FROM blocks WHERE user_id=?", (uid,))
            db.execute("DELETE FROM strikes WHERE user_id=?", (uid,))
            db.execute("DELETE FROM ip_observations WHERE user_id=?", (uid,))


def parse_ips(payload: dict) -> tuple[set[str], int]:
    """Union IPs across nodes. Count unique IPs, NOT connections. Return reporting node count."""
    if not isinstance(payload, dict) or not isinstance(payload.get("nodes"), dict):
        raise ValueError("Invalid online-IP response: nodes object missing")
    ips: set[str] = set()
    reports = 0
    for node_id, node in payload["nodes"].items():
        if node is None:  # node unavailable: not a confirmed zero
            continue
        if not isinstance(node, dict) or not isinstance(node.get("ips"), dict):
            raise ValueError(f"Invalid node stats: {node_id}")
        reports += 1
        for raw_ip, connections in node["ips"].items():
            if isinstance(connections, bool) or not isinstance(connections, int) or connections < 0:
                raise ValueError("Invalid connection count")
            if connections == 0:
                continue
            ip = ipaddress.ip_address(str(raw_ip).strip())
            # e.g. ::ffff:192.0.2.1 == 192.0.2.1
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            ips.add(ip.compressed)
    return ips, reports


PANEL_NOT_CONFIGURED = ('تنظیمات پنل وارد نشده است. /setpanel را در پیام خصوصی بات بفرستید '
                        'و نشانی، نام کاربری و رمز عبور مدیر پنل را وارد کنید.')


class PasarGuard:
    def __init__(self, base_url: str, api_key: str = "", *, username: str = "", password: str = "", transport=None):
        if any(c.isspace() or ord(c) < 32 or c == '\\' for c in base_url):
            raise PanelConfigError("url")
        try:
            url = httpx.URL(base_url.rstrip("/"))
        except (httpx.InvalidURL, ValueError):
            raise PanelConfigError("url") from None
        local_http = url.scheme == "http" and url.host in ("localhost", "127.0.0.1", "::1")
        if (not url.host or url.userinfo or url.query or url.fragment
                or (url.port is not None and not 1 <= url.port <= 65535)):
            raise PanelConfigError("url")
        if url.scheme != "https" and not local_http:
            raise PanelConfigError("https")
        if username or password or not api_key:
            if (not username or not password or any(c.isspace() for c in username)
                    or any(ord(c) < 32 or ord(c) == 127 for c in username + password)):
                raise PanelConfigError("credentials")
            self._credentials = {"username": username, "password": password, "grant_type": "password"}
            headers = {}
        else:
            if not api_key.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in api_key):
                raise PanelConfigError("key")
            self._credentials = None
            headers = {"X-Api-Key": api_key}
        # The UI and the API may sit under a reverse-proxy prefix.
        path = url.path.rstrip("/")
        for suffix in ("/dashboard", "/api"):
            if path.endswith(suffix):
                path = path.removesuffix(suffix)
                break
        self.base_url = str(url.copy_with(path=path)).rstrip("/")
        self._token: str | None = None
        self._auth_lock = asyncio.Lock()
        self._ip_route_lock = asyncio.Lock()
        self._ip_uses_username: bool | None = None
        self.client = httpx.AsyncClient(
            base_url=self.base_url, timeout=httpx.Timeout(15, connect=5), follow_redirects=False,
            headers={"Accept": "application/json", **headers},
            limits=httpx.Limits(max_connections=12), transport=transport,
        )

    async def close(self):
        await self.client.aclose()

    async def get(self, path: str, params=None, retries: int = 0):
        return await self._request("GET", path, params=params, retries=retries)

    async def authenticate(self, *, rejected: str | None = None) -> str:
        async with self._auth_lock:
            if self._token is None or self._token == rejected:
                self._token = None
                data = await self._request("POST", "/api/admin/token", form_data=self._credentials, retries=0)
                token = data.get("access_token")
                if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
                    raise PanelResponseError("invalid_access_token")
                self._token = token
            return self._token

    async def _request(self, method: str, path: str, *, params=None, json_data=None, form_data=None, retries: int = 2):
        token = await self.authenticate() if self._credentials and form_data is None else None
        refreshed = False

        async def request():
            headers = {"Authorization": f"Bearer {token}"} if token else None
            return await self.client.request(method, path, params=params, json=json_data,
                                             data=form_data, headers=headers)

        for attempt in range(retries + 1):
            try:
                response = await request()
                if response.status_code == 401 and token is not None and not refreshed:
                    refreshed = True
                    token = await self.authenticate(rejected=token)
                    response = await request()
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict):
                    raise PanelResponseError("non_object")
                return data
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if not 500 <= status < 600 or attempt == retries:
                    raise PanelHTTPError(method, path, status, exc.response) from exc
            except ValueError as exc:
                if attempt == retries:
                    raise PanelResponseError("invalid_json") from exc
            except httpx.HTTPError as exc:
                if attempt == retries:
                    raise PanelError(f"PasarGuard {method} {path} failed: {type(exc).__name__}") from exc
            await asyncio.sleep(0.5 * (attempt + 1))

    async def users(self) -> list[dict]:
        all_users: list[dict] = []
        offset, page_size = 0, 100
        while True:
            data = await self.get("/api/users", params={"offset": offset, "limit": page_size, "status": "active", "load_sub": "false"})
            page, total = data.get("users"), data.get("total")
            if (not isinstance(page, list) or any(not isinstance(user, dict) for user in page)
                    or type(total) is not int or total < 0):
                raise PanelResponseError("invalid_user_list")
            if len(page) > page_size:
                raise PanelResponseError("invalid_pagination")
            all_users.extend(page)
            offset += len(page)
            if offset >= total:
                break
            if not page or len(all_users) > 100000:
                raise PanelResponseError("incomplete_pagination")
        if len({u.get("id") for u in all_users}) != len(all_users):
            raise PanelResponseError("duplicate_users")
        return all_users

    async def online_ips(self, uid: int, *, username: str | None = None) -> tuple[set[str], int]:
        identifier = str(uid)
        if username is not None:
            async with self._ip_route_lock:
                if self._ip_uses_username is None:
                    try:
                        info = await self.get("/api/system")
                    except PanelHTTPError as exc:
                        # Older versions expose /api/system to all authenticated admins.
                        if exc.status != 403:
                            raise
                        self._ip_uses_username = False
                    else:
                        version = info.get("version")
                        match = re.match(r"v?([0-9]+)\.", version) if isinstance(version, str) else None
                        if not match or int(match[1]) < 3:
                            raise PanelResponseError("unknown_panel_version")
                        self._ip_uses_username = int(match[1]) < 5
            if self._ip_uses_username:
                identifier = quote(username, safe="")
        data = await self.get(f"/api/node/online_stats/{identifier}/ip")
        try:
            return parse_ips(data)
        except ValueError as exc:
            raise PanelResponseError("invalid_node_stats") from exc

    async def user(self, username: str, *, uid: int | None = None) -> dict:
        """Prefer ID routes on v5; only fall back to username on older panels."""
        if uid is not None:
            try:
                return await self.get(f"/api/user/by-id/{uid}")
            except PanelHTTPError as exc:
                if exc.status != 404:
                    raise
        return await self.get(f"/api/user/{quote(username, safe='')}")

    async def _toggle(self, username: str, *, uid: int | None, disabled: bool):
        """Switch status. On older panels, verify identity before a name-based write."""
        data = None
        if uid is not None:
            try:
                data = await self._request("PUT", f"/api/user/by-id/{uid}/disabled", json_data={"disabled": disabled})
            except PanelHTTPError as exc:
                if exc.status != 404:
                    raise
        if data is None:
            if uid is not None:
                current = await self.get(f"/api/user/{quote(username, safe='')}")
                if current.get('id') != uid:
                    raise PanelResponseError('identity_mismatch')
            data = await self._request("PUT", f"/api/user/{quote(username, safe='')}/disabled", json_data={"disabled": disabled})
        if uid is not None and data.get('id') != uid:
            raise PanelResponseError('identity_mismatch')
        if data.get("status") != ("disabled" if disabled else "active"):
            raise PanelResponseError("unconfirmed_status")

    async def disable(self, username: str, *, uid: int | None = None):
        await self._toggle(username, uid=uid, disabled=True)

    async def enable(self, username: str, *, uid: int | None = None):
        await self._toggle(username, uid=uid, disabled=False)


@dataclass
class ScanSummary:
    users: int = 0
    sampled: int = 0
    violations: int = 0
    disabled: int = 0
    unknown: int = 0
    errors: list[Failure] = field(default_factory=list)
    time: str = field(default_factory=now_utc)
    busy: bool = False
    skipped: bool = False
    listed: bool = False


Notifier = Callable[[str], Awaitable[None]]


class Monitor:
    def __init__(self, panel: PasarGuard | None, store: Store, notify: Notifier, *, clock=time.time):
        self.panel, self.store, self.notify = panel, store, notify
        self.lock = asyncio.Lock()
        self.clock = clock
        self.last = ScanSummary()

    async def check(self, *, on_start: Callable[[], Awaitable[None]] | None = None) -> ScanSummary:
        if self.lock.locked():
            return ScanSummary(busy=True)
        async with self.lock:
            if self.panel is None:
                return ScanSummary(skipped=True)
            if on_start is not None:
                await on_start()
            summary = ScanSummary()
            try:
                await self._check(summary)
            except Exception as exc:
                stage = 'خواندن یا ثبت داده‌های اسکن' if isinstance(exc, sqlite3.Error) else 'پردازش نتایج اسکن'
                summary.errors.append(record_failure(log, exc, stage))
            self.last = summary
            return summary

    async def _check(self, summary: ScanSummary):
        assert self.panel
        window = self.store.number("window")
        self.store.prune_observations(self.clock() - window)
        try:
            users = await self.panel.users()
        except Exception as exc:
            summary.errors.append(record_failure(log, exc, 'دریافت فهرست کاربران از پنل'))
            return
        exempt, limits = self.store.exemptions(), self.store.limits()
        users = [u for u in users if u.get("status") == "active" and u.get("username") not in exempt]
        summary.users = len(users)
        summary.listed = True
        BATCH_SIZE = 4
        BATCH_DELAY = 1.0

        async def sample(u):
            try:
                uid = u["id"]
                if type(uid) is not int or not isinstance(u["username"], str):
                    raise PanelResponseError("invalid_user_list")
                snapshot = await self.panel.online_ips(uid, username=u["username"])
                return (u, snapshot, None, self.clock())
            except Exception as exc:
                return (u, None, record_failure(log, exc, 'دریافت آدرس‌های IP از نودها'), None)

        results = []
        for i in range(0, len(users), BATCH_SIZE):
            batch = users[i:i + BATCH_SIZE]
            batch_results = await asyncio.gather(*(sample(u) for u in batch))
            results.extend(batch_results)
            if i + BATCH_SIZE < len(users):
                await asyncio.sleep(BATCH_DELAY)
        for user, stats, error, sampled_at in results:
            if error:
                summary.errors.append(error)
                if type(user.get("id")) is int:
                    self.store.clear_strike(user["id"])
                continue
            ips, reports = stats
            if reports == 0:
                summary.unknown += 1
                self.store.clear_strike(user["id"])
                continue
            summary.sampled += 1
            uid, name = user["id"], user["username"]
            # An admin may manually re-enable a formerly bot-blocked user.
            # Clear that stale record so the user can be monitored again.
            if self.store.was_blocked(uid):
                self.store.unblock(uid)
            # The API provides only an observed online snapshot. Persist
            # samples and count IPs seen inside the rolling window.
            window_ips = self.store.observe(uid, ips, window, timestamp=sampled_at)
            limit = limits.get(name, self.store.number("limit"))
            # Do not act solely on stale history if this scan saw no live IP.
            if not ips or len(window_ips) <= limit:
                self.store.clear_strike(uid)
                continue
            summary.violations += 1
            hits, reported = self.store.strike(uid)
            hits = min(self.store.number("consecutive"), hits + 1)
            threshold = self.store.number("consecutive")
            if hits >= threshold:
                if self.store.number("dry_run"):
                    if not reported:
                        self.store.set_strike(uid, name, hits, True)
                        await self._safe_notify(f"🧪 گزارش آزمایشی | {name}\nIPهای یکتا در {window} ثانیه: {len(window_ips)} / مجاز: {limit}\nنودهای گزارش‌دهنده: {reports}\nIPها: {', '.join(sorted(window_ips)[:12])}\nکاربر قطع نشد.")
                    else:
                        self.store.set_strike(uid, name, hits, True)
                elif not self.store.was_blocked(uid):
                    # Protect against an admin changing account status during the scan.
                    stage = 'دریافت وضعیت کاربر پیش از غیرفعال‌سازی'
                    try:
                        latest = await self.panel.user(name, uid=uid)
                        if latest.get("id") != uid or latest.get("status") != "active":
                            self.store.clear_strike(uid)
                            continue
                        stage = 'غیرفعال‌سازی حساب در پنل'
                        await self.panel.disable(name, uid=uid)
                        stage = 'ثبت غیرفعال‌سازی در دیتابیس'
                        self.store.block(uid, name, window_ips, limit)
                        summary.disabled += 1
                        await self._safe_notify(f"⛔️ کاربر غیرفعال شد: {name}\nIPهای یکتا در {window} ثانیه: {len(window_ips)} / مجاز: {limit}\nنودهای گزارش‌دهنده: {reports}\nIPها: {', '.join(sorted(window_ips)[:12])}\nبرای فعال‌سازی: /enable {name}")
                    except Exception as exc:
                        summary.errors.append(record_failure(log, exc, stage))
                        self.store.set_strike(uid, name, hits, reported)
                else:
                    self.store.clear_strike(uid)
            else:
                self.store.set_strike(uid, name, hits, reported)

    async def _safe_notify(self, message: str):
        try:
            await self.notify(message)
        except Exception as exc:
            record_failure(log, exc, 'ارسال اعلان پایش به تلگرام')

    async def enable_blocked(self, username: str) -> str:
        if self.panel is None:
            return PANEL_NOT_CONFIGURED
        item = self.store.blocked_user(username)
        if item is None:
            return "این کاربر توسط این بات مسدود نشده؛ برای امنیت تغییری انجام نشد."
        async with self.lock:
            user = await self.panel.user(username, uid=item["user_id"])
            if user.get("id") != item["user_id"]:
                raise PanelResponseError("identity_mismatch")
            if user.get("status") != "disabled":
                self.store.unblock(item["user_id"])
                return "کاربر قبلاً از حالت disabled خارج شده بود؛ رکورد محلی پاک شد."
            await self.panel.enable(username, uid=item["user_id"])
            self.store.unblock(item["user_id"])
            return f"✅ کاربر {username} دوباره فعال شد."
