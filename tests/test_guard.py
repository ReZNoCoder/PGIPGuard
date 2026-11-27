import asyncio
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs

import httpx

from guard import Store, PasarGuard, Monitor, parse_ips, PanelError, PanelHTTPError


class ParseTests(unittest.TestCase):
    def test_union_and_mapped_v6_and_connection_count(self):
        ips, reporting = parse_ips({"nodes": {
            "1": {"ips": {"192.0.2.1": 4, "2001:db8::1": 1}},
            "2": {"ips": {"::ffff:192.0.2.1": 2, "192.0.2.2": 1}},
            "3": None,
        }})
        self.assertEqual(ips, {'192.0.2.1', '192.0.2.2', '2001:db8::1'})
        self.assertEqual(reporting, 2)

    def test_unknown_and_bad_data(self):
        self.assertEqual(parse_ips({'nodes': {}}), (set(), 0))
        with self.assertRaises(ValueError):
            parse_ips({'nodes': {'1': {'ips': {'not-an-ip': 2}}}})
        with self.assertRaises(ValueError):
            parse_ips({'nodes': {'1': {'ips': {'192.0.2.1': True}}}})

    def test_panel_credentials_replace_legacy_key_without_changing_other_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'state.db')
            store = Store(path)
            store.set('limit', 7)
            with store.db() as db:
                db.executemany('INSERT INTO settings(key,value) VALUES (?,?)',
                               [('panel_url', 'https://old.example.test'), ('panel_api_key', 'old-key')])
            self.assertEqual(store.panel_config(), ('https://old.example.test', '', '', 'old-key'))
            store.set_panel_config('https://new.example.test', 'admin', 'password')
            reopened = Store(path)
            self.assertEqual(reopened.panel_config(), ('https://new.example.test', 'admin', 'password', ''))
            self.assertEqual(reopened.number('limit'), 7)


class PanelClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_password_login_uses_base_url_and_refreshes_a_rejected_token_once(self):
        login_count = 0
        auth_headers = []

        async def handler(request):
            nonlocal login_count
            self.assertNotIn('X-Api-Key', request.headers)
            if request.url.path == '/proxy/api/admin/token':
                self.assertEqual(request.method, 'POST')
                self.assertNotIn('Authorization', request.headers)
                self.assertEqual(parse_qs(request.content.decode()), {
                    'username': ['operator'], 'password': ['a  +&pass'], 'grant_type': ['password'],
                })
                login_count += 1
                return httpx.Response(200, json={'access_token': f'test-token-{login_count}'})
            self.assertEqual(request.url.path, '/proxy/api/users')
            auth = request.headers['Authorization']
            auth_headers.append(auth)
            if auth == 'Bearer test-token-1':
                await asyncio.sleep(0)
                return httpx.Response(401)
            return httpx.Response(200, json={'users': [], 'total': 0})

        panel = PasarGuard('https://panel.example.test/proxy/dashboard/', username='operator',
                           password='a  +&pass', transport=httpx.MockTransport(handler))
        self.addAsyncCleanup(panel.close)
        self.assertEqual(panel.base_url, 'https://panel.example.test/proxy')
        self.assertEqual(await asyncio.gather(panel.users(), panel.users()), [[], []])
        self.assertEqual(login_count, 2)
        self.assertEqual(auth_headers.count('Bearer test-token-2'), 2)

    async def test_version_selects_the_correct_ip_route_even_for_numeric_usernames(self):
        for version, identifier in [('v3.0.0', '123'), ('4.0.2', '123'), ('5.2.1', '17'), (None, '17')]:
            with self.subTest(version=version):
                calls = []

                def handler(request):
                    calls.append(request.url.path)
                    if request.url.path == '/api/system':
                        return httpx.Response(200, json={'version': version}) if version else httpx.Response(403)
                    self.assertEqual(request.url.path, f'/api/node/online_stats/{identifier}/ip')
                    return httpx.Response(200, json={'nodes': {'1': {'ips': {'192.0.2.1': 1}}}})

                panel = PasarGuard('https://panel.example.test/api/', 'old-key', transport=httpx.MockTransport(handler))
                try:
                    self.assertEqual(await panel.online_ips(17, username='123'), ({'192.0.2.1'}, 1))
                    self.assertEqual(await panel.online_ips(17, username='123'), ({'192.0.2.1'}, 1))
                    self.assertEqual(calls.count('/api/system'), 1)
                finally:
                    await panel.close()

    async def test_real_missing_user_is_not_retried_using_a_different_identifier(self):
        def handler(request):
            if request.url.path == '/api/system':
                return httpx.Response(200, json={'version': '5.2.1'})
            self.assertEqual(request.url.path, '/api/node/online_stats/17/ip')
            return httpx.Response(404, json={'detail': 'User not found'})

        panel = PasarGuard('https://panel.example.test', 'old-key', transport=httpx.MockTransport(handler))
        self.addAsyncCleanup(panel.close)
        with self.assertRaises(PanelHTTPError) as error:
            await panel.online_ips(17, username='123')
        self.assertEqual(error.exception.status, 404)

    async def test_plain_http_is_only_allowed_on_loopback(self):
        transport = httpx.MockTransport(lambda _: httpx.Response(200, json={}))
        for url in ('http://localhost:8080', 'http://127.0.0.1:8080', 'http://[::1]:8080'):
            with self.subTest(url=url):
                panel = PasarGuard(url, 'fake-key', transport=transport)
                await panel.close()
        for url in ('http://localhost.example.test', 'http://127.0.0.1.example.test',
                    'http://localhost@elsewhere.test', 'https://user:secret@example.test',
                    'https://example.test?key=secret', 'https://example.test:bad', 'https:///'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                PasarGuard(url, 'fake-key', transport=transport)

    async def test_network_errors_do_not_include_transport_details(self):
        def fail(request):
            raise httpx.ReadError('secret from the transport', request=request)

        panel = PasarGuard('https://panel.example.test', 'fake-key', transport=httpx.MockTransport(fail))
        self.addAsyncCleanup(panel.close)
        with self.assertRaisesRegex(PanelError, r'failed: ReadError$') as caught:
            await panel.get('/api/users')
        self.assertNotIn('secret', str(caught.exception))


class MonitorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(str(Path(self.temp.name) / 'state.db'))
        self.events = []
        self.panel_status = 'active'
        self.supports_id = True
        self.id_access_forbidden = False
        self.fail_ips = False
        self.panel_version = '5.2.1'
        self.online_identifier = '17'
        self.last_disable_payload = None
        self.ips = {'1': {'ips': {'192.0.2.1': 1, '192.0.2.2': 1, '192.0.2.3': 2}},
                    '2': {'ips': {'192.0.2.1': 1}}}
        self.users_list = [{'id': 17, 'username': 'demo_user', 'status': 'active'}]
        self.calls = {'users': 0, 'online': 0, 'disable': 0, 'enable': 0}

        def handler(req: httpx.Request) -> httpx.Response:
            uri = req.url.path
            if uri == '/api/system':
                return httpx.Response(200, json={'version': self.panel_version})
            if uri == '/api/users':
                self.calls['users'] += 1
                off = int(req.url.params.get('offset', 0))
                return httpx.Response(200, json={'users': self.users_list[off:off+1], 'total': len(self.users_list)})
            if uri == f'/api/node/online_stats/{self.online_identifier}/ip':
                self.calls['online'] += 1
                if self.fail_ips:
                    return httpx.Response(503, json={'detail': 'offline'})
                return httpx.Response(200, json={'nodes': self.ips})
            if uri.startswith('/api/user/by-id/17'):
                if self.id_access_forbidden:
                    return httpx.Response(403, json={'detail': 'Forbidden'})
                if not self.supports_id:
                    return httpx.Response(404, json={'detail': 'not supported'})
            if uri in ('/api/user/demo_user', '/api/user/by-id/17'):
                return httpx.Response(200, json={'id': 17, 'username': 'demo_user', 'status': self.panel_status})
            if uri in ('/api/user/demo_user/disabled', '/api/user/by-id/17/disabled'):
                import json
                payload = json.loads(req.content)
                self.last_disable_payload = payload
                if payload['disabled']:
                    self.calls['disable'] += 1
                    self.panel_status = 'disabled'
                else:
                    self.calls['enable'] += 1
                    self.panel_status = 'active'
                return httpx.Response(200, json={'id': 17, 'status': self.panel_status})
            raise AssertionError(f'unexpected route {req.method} {uri}')

        self.pg = PasarGuard('https://example.com', 'pg_key_fake', transport=httpx.MockTransport(handler))
        async def notify(msg):
            self.events.append(msg)
        self.monitor = Monitor(self.pg, self.store, notify)

    async def asyncTearDown(self):
        await self.pg.close()
        self.temp.cleanup()

    async def test_scan_uses_username_with_a_legacy_panel(self):
        self.panel_version = '4.0.2'
        self.online_identifier = 'demo_user'
        scan = await self.monitor.check()
        self.assertEqual(scan.sampled, 1)
        self.assertFalse(scan.errors)
        self.assertEqual(self.calls['online'], 1)

    async def test_new_route_and_old_panel_fallback(self):
        self.store.set('dry_run', 0)
        self.supports_id = False
        await self.monitor.check()
        scan = await self.monitor.check()
        self.assertEqual(scan.disabled, 1)
        self.assertEqual(self.calls['disable'], 1)

    async def test_no_fallback_on_permission_denied(self):
        self.store.set('dry_run', 0)
        self.id_access_forbidden = True
        await self.monitor.check()
        scan = await self.monitor.check()
        self.assertEqual(scan.disabled, 0)
        self.assertTrue(scan.errors)

    async def test_dry_run_never_disables(self):
        r1 = await self.monitor.check()
        r2 = await self.monitor.check()
        r3 = await self.monitor.check()
        self.assertEqual([r1.disabled, r2.disabled, r3.disabled], [0, 0, 0])
        self.assertEqual(self.calls['disable'], 0)
        self.assertEqual(len([x for x in self.events if 'گزارش آزمایشی' in x]), 1)

    async def test_live_disables_after_two_confirmations_and_manual_reenable(self):
        self.store.set('dry_run', 0)
        r1 = await self.monitor.check()
        self.assertEqual(r1.disabled, 0)
        r2 = await self.monitor.check()
        self.assertEqual(r2.disabled, 1)
        self.assertEqual(self.calls['disable'], 1)
        self.assertEqual(self.last_disable_payload, {'disabled': True})
        self.assertTrue(self.store.was_blocked(17))
        answer = await self.monitor.enable_blocked('demo_user')
        self.assertIn('فعال', answer)
        self.assertEqual(self.calls['enable'], 1)
        self.assertFalse(self.store.was_blocked(17))
        await self.monitor.check()
        self.assertEqual(self.calls['disable'], 1)

    async def test_exempt_user_and_override_limit(self):
        self.store.set('dry_run', 0)
        self.store.exempt('demo_user', True)
        await self.monitor.check()
        await self.monitor.check()
        self.assertEqual(self.calls['online'], 0)
        self.store.exempt('demo_user', False)
        self.store.set_limit('demo_user', 3)
        await self.monitor.check()
        await self.monitor.check()
        self.assertEqual(self.calls['disable'], 0)

    async def test_error_resets_strike(self):
        self.store.set('dry_run', 0)
        await self.monitor.check()
        self.fail_ips = True
        result = await self.monitor.check()
        self.assertEqual(len(result.errors), 1)
        self.fail_ips = False
        result = await self.monitor.check()
        self.assertEqual(result.disabled, 0)
        result = await self.monitor.check()
        self.assertEqual(result.disabled, 1)

    async def test_no_sample_does_not_disable(self):
        self.store.set('dry_run', 0)
        self.ips = {}
        r = await self.monitor.check()
        self.assertEqual(r.unknown, 1)
        self.assertEqual(r.disabled, 0)
        self.assertEqual(self.calls['disable'], 0)

    async def test_pending_manual_disabled_never_changed(self):
        self.store.set('dry_run', 0)
        await self.monitor.check()
        self.panel_status = 'disabled' # changed in dashboard before second check
        r = await self.monitor.check()
        self.assertEqual(r.disabled, 0)
        self.assertEqual(self.calls['disable'], 0)

    async def test_pagination_detects_incomplete(self):
        self.users_list = [{'id': 17, 'username': 'demo_user', 'status': 'active'},
                           {'id': 18, 'username': 'other', 'status': 'active'}]
        # The mock only returns one record at a time even if limit=100: next offset progresses.
        users = await self.pg.users()
        self.assertEqual(len(users), 2)
        self.assertEqual(self.calls['users'], 2)

    def snapshot_ips(self, *ips):
        self.ips = {'1': {'ips': {ip: 1 for ip in ips}}}

    async def test_rolling_window_counts_sequential_ips_and_disables(self):
        self.store.set('dry_run', 0)
        self.store.set('window', 120)
        self.clock_time = 0.0
        self.monitor.clock = lambda: self.clock_time
        for timestamp, ip in [(0, '192.0.2.1'), (40, '192.0.2.2'),
                              (80, '192.0.2.3')]:
            self.clock_time = float(timestamp)
            self.snapshot_ips(ip)
            scan = await self.monitor.check()
            self.assertEqual(scan.disabled, 0)
        self.assertEqual(self.store.strike(17)[0], 1)
        self.assertEqual(len(self.store.observed_ips(17, 120, timestamp=80)), 3)
        self.clock_time = 100.0
        scan = await self.monitor.check()
        self.assertEqual(scan.disabled, 1)
        self.assertEqual(self.calls['disable'], 1)
        self.assertTrue(any('IPهای یکتا در 120 ثانیه' in e for e in self.events))

    async def test_old_ips_expire_from_window_and_clear_strikes(self):
        self.store.set('window', 120)
        self.clock_time = 0.0
        self.monitor.clock = lambda: self.clock_time
        for timestamp, ip in [(0, '192.0.2.1'), (40, '192.0.2.2'),
                              (80, '192.0.2.3')]:
            self.clock_time = float(timestamp)
            self.snapshot_ips(ip)
            await self.monitor.check()
        self.assertEqual(self.store.strike(17)[0], 1)
        self.clock_time = 161.0
        self.snapshot_ips('192.0.2.3')
        scan = await self.monitor.check()
        self.assertEqual(scan.violations, 0)
        self.assertEqual(self.store.observed_ips(17, 120, timestamp=161), {'192.0.2.3'})
        self.assertEqual(self.store.strike(17)[0], 0)

    async def test_no_current_ip_never_disables_from_old_history(self):
        self.store.set('dry_run', 0)
        self.clock_time = 0.0
        self.monitor.clock = lambda: self.clock_time
        self.snapshot_ips('192.0.2.1', '192.0.2.2', '192.0.2.3')
        await self.monitor.check()
        self.clock_time = 30.0
        self.snapshot_ips()
        scan = await self.monitor.check()
        self.assertEqual(scan.disabled, 0)
        self.assertEqual(self.store.strike(17)[0], 0)

    async def test_history_survives_process_restart(self):
        self.store.observe(17, {'192.0.2.1'}, 120, timestamp=20.0)
        self.store.observe(17, {'192.0.2.2'}, 120, timestamp=30.0)
        reopened = Store(self.store.path)
        self.assertEqual(reopened.observed_ips(17, 120, timestamp=31), {'192.0.2.1', '192.0.2.2'})
        reopened.prune_observations(20)
        self.assertEqual(reopened.observed_ips(17, 120, timestamp=31), {'192.0.2.2'})

    async def test_upgrade_from_window_db_forces_dry_once(self):
        self.store.set('dry_run', 0)
        self.store.set_strike(17, 'demo_user', 1, False)
        with self.store.db() as db:
            db.execute("DELETE FROM settings WHERE key='upgrade_v3'")
        new = Store(self.store.path)
        self.assertEqual(new.number('dry_run'), 1)
        self.assertEqual(new.strike(17)[0], 0)
        new.set('dry_run', 0)
        Store(self.store.path)
        self.assertEqual(new.number('dry_run'), 0)

    async def test_clear_all_strikes(self):
        self.store.set_strike(17, 'demo_user', 2, True)
        self.store.clear_all_strikes()
        self.assertEqual(self.store.strike(17)[0], 0)

    async def test_upgrade_from_legacy_db_forces_dry_mode_and_resets_strikes(self):
        self.store.set('dry_run', 0)
        self.store.set_strike(17, 'demo_user', 1, False)
        with self.store.db() as db:
            db.execute("DELETE FROM settings WHERE key='window'")
            db.execute("DELETE FROM settings WHERE key='upgrade_v3'")
        reloaded = Store(self.store.path)
        self.assertEqual(reloaded.number('window'), 120)
        self.assertEqual(reloaded.number('dry_run'), 1)
        self.assertEqual(reloaded.strike(17)[0], 0)
        # Reopening the new version should not reset an explicit live choice.
        reloaded.set('dry_run', 0)
        Store(self.store.path)
        self.assertEqual(reloaded.number('dry_run'), 0)

    async def test_window_setting_migrates_without_erasing_old_settings(self):
        self.store.set('limit', 4)
        self.store.set('interval', 300)
        reopened = Store(self.store.path)
        self.assertEqual(reopened.number('window'), 120)
        self.assertEqual(reopened.number('limit'), 4)
        self.assertEqual(reopened.number('interval'), 300)

    async def test_scan_interval_also_updates_window_and_resets_strikes(self):
        self.store.set('interval', 120)
        self.store.set('window', 30)
        self.store.set_strike(17, 'demo_user', 2, False)
        self.store.set_scan_period(360)
        self.assertEqual(self.store.number('interval'), 360)
        self.assertEqual(self.store.number('window'), 360)
        self.assertEqual(self.store.strike(17)[0], 0)
        reopened = Store(self.store.path)
        self.assertEqual(reopened.number('window'), 360)

    async def test_custom_window_kept_until_next_interval_change(self):
        self.store.set_scan_period(360)
        self.store.set('window', 900)
        self.assertEqual(self.store.number('window'), 900)
        self.store.set_scan_period(300)
        self.assertEqual(self.store.number('window'), 300)
        self.assertEqual(self.store.number('interval'), 300)

    async def test_invalid_scan_period_does_not_touch_settings(self):
        self.store.set_scan_period(120)
        with self.assertRaises(ValueError):
            self.store.set_scan_period(3601)
        self.assertEqual(self.store.number('interval'), 120)
        self.assertEqual(self.store.number('window'), 120)

    async def test_enable_never_touches_other_users(self):
        text = await self.monitor.enable_blocked('demo_user')
        self.assertIn('تغییری انجام نشد', text)
        self.assertEqual(self.calls['enable'], 0)


if __name__ == '__main__':
    unittest.main()
