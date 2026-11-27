import asyncio
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from telegram import Chat, Message, User
from telegram.error import BadRequest, NetworkError, RetryAfter

import bot
from guard import Monitor, PanelHTTPError, ScanSummary, Store
from resusage import ResourceTracker


class PanelCommandTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.store = Mock()
        self.old_panel = AsyncMock()
        self.monitor = SimpleNamespace(lock=asyncio.Lock())
        self.reply = AsyncMock(return_value=SimpleNamespace(message_id=2, chat_id=101, delete=AsyncMock()))
        self.update = SimpleNamespace(effective_user=SimpleNamespace(id=101),
                                      effective_chat=SimpleNamespace(type='private', id=101),
                                      effective_message=SimpleNamespace(message_id=1, chat_id=101,
                                                                         reply_text=self.reply, delete=AsyncMock()),
                                      callback_query=None)
        patches = patch.multiple(bot, STORE=self.store, PANEL=self.old_panel,
                                 MONITOR=self.monitor, ADMIN_IDS={101}, _dashboards={})
        patches.start()
        self.addCleanup(patches.stop)

    async def test_settings_require_an_admin_in_private_chat(self):
        self.update.effective_chat.type = 'group'
        context = SimpleNamespace(args=['https://new.example.test', 'test-key'])
        await bot.setpanel_command(self.update, context)
        self.update.effective_chat.type = 'private'
        self.update.effective_user.id = 102
        await bot.setpanel_command(self.update, context)
        self.store.set_panel_config.assert_not_called()
        self.reply.assert_not_awaited()

    async def test_invalid_url_leaves_previous_configuration_in_place(self):
        context = SimpleNamespace(args=['http://localhost.example.test', 'test-key'])
        await bot.setpanel_command(self.update, context)
        self.store.set_panel_config.assert_not_called()
        self.assertIs(bot.PANEL, self.old_panel)
        self.assertIs(bot.MONITOR, self.monitor)
        self.old_panel.close.assert_not_awaited()
        self.assertIn('تنظیم پنل ناموفق بود', self.update.effective_message.reply_text.await_args.args[0])

    async def test_active_scan_keeps_its_panel_connection(self):
        context = SimpleNamespace(args=['https://new.example.test', 'test-key'])
        async with self.monitor.lock:
            await bot.setpanel_command(self.update, context)
        self.store.set_panel_config.assert_not_called()
        self.old_panel.close.assert_not_awaited()

    async def test_valid_settings_are_applied_and_close_the_old_client(self):
        new_panel = AsyncMock()
        context = SimpleNamespace(args=['https://new.example.test/', 'test-key'])
        with patch.object(bot, 'PasarGuard', return_value=new_panel):
            await bot.setpanel_command(self.update, context)
        self.store.set_panel_config.assert_called_once_with('https://new.example.test', 'test-key')
        self.assertIs(bot.PANEL, new_panel)
        self.assertIs(bot.MONITOR.panel, new_panel)
        self.old_panel.close.assert_awaited_once()

    async def test_panel_command_never_echoes_the_api_key(self):
        self.store.panel_config.return_value = ('https://new.example.test/?key=legacy-key', 'short')
        await bot.panel_command(self.update, None)
        self.assertNotIn('short', self.reply.await_args.args[0])
        self.assertNotIn('legacy-key', self.reply.await_args.args[0])


class DashboardTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(str(Path(temp.name) / 'dashboard.sqlite3'))
        self.monitor = Monitor(None, self.store, AsyncMock())
        self.resources = ResourceTracker(cpu_seconds=lambda: 0.0, ram_mb=lambda: 48.4,
                                         total_mb=lambda: 8000, peak_mb=lambda: 48.4)
        self.sponsor_settings = AsyncMock(return_value=('', ''))
        patches = patch.multiple(
            bot, STORE=self.store, MONITOR=self.monitor, RESOURCES=self.resources,
            ADMIN_IDS={101}, sponsor_settings=self.sponsor_settings, _last_dashboard_scan=None,
            _recent_scan_alerts={}, _sponsor_report_until={}, _sponsor_reports_pending=set(), _dashboards={},
        )
        patches.start()
        self.addCleanup(patches.stop)
        self.message_id = 0
        self.send = AsyncMock(side_effect=self.confirm_delivery)
        self.message = self.make_message()
        self.query = SimpleNamespace(data='', answer=AsyncMock(), edit_message_text=AsyncMock())
        self.update = SimpleNamespace(effective_user=SimpleNamespace(id=101),
                                      effective_chat=SimpleNamespace(type='private', id=101),
                                      effective_message=self.message, callback_query=None)
        self.context = SimpleNamespace(application=Mock())
        self.context.application.job_queue.get_jobs_by_name.return_value = ()
        self.tasks = []
        self.context.application.create_task.side_effect = self.create_task

    def make_message(self, text=None, chat_id=101):
        self.message_id += 1
        return SimpleNamespace(message_id=self.message_id, chat_id=chat_id, text=text,
                               reply_text=self.send, edit_text=AsyncMock(), delete=AsyncMock())

    async def confirm_delivery(self, *args, **kwargs):
        return self.make_message(chat_id=self.update.effective_chat.id)

    def create_task(self, coro, **kwargs):
        task = asyncio.create_task(coro)
        self.tasks.append(task)
        return task

    async def press(self, data, *, wait=True, source=None):
        before = len(self.tasks)
        self.query.data = data
        event = SimpleNamespace(**vars(self.update))
        event.callback_query = self.query
        event.effective_message = source or bot.dashboard_session(self.update).message or self.make_message()
        await bot.callback(event, self.context)
        if wait and len(self.tasks) > before:
            await self.tasks[-1]

    def editor(self):
        return bot.dashboard_session(self.update).message.edit_text

    async def type_message(self, text):
        event = SimpleNamespace(**vars(self.update))
        event.effective_message = self.make_message(text, self.update.effective_chat.id)
        await bot.text_input(event, self.context)
        return event.effective_message

    async def test_start_shows_formatted_dashboard_without_fabricated_statistics(self):
        await bot.start(self.update, self.context)
        call = self.message.reply_text.await_args
        text = call.args[0]
        for heading in (bot.DASHBOARD_TITLE, *bot.DASHBOARD_HEADINGS):
            self.assertIn(f'<b>{heading}</b>', text)
        self.assertIn('آزمایشی (بدون قطع)', text)
        self.assertIn('بررسی خودکار: فعال 🟢', text)
        self.assertIn('فاصلهٔ بررسی: ۱۲۰ ثانیه', text)
        self.assertIn('کاربران فعال (مشمول بررسی): نامشخص', text)
        self.assertIn('هنوز بررسی‌ای ثبت نشده است.', text)
        self.assertIn('هنوز آماری ثبت نشده است.', text)
        self.assertNotIn('SPONSOR', text)
        self.assertEqual([len(row) for row in call.kwargs['reply_markup'].inline_keyboard], [3, 3, 2, 3, 2, 1])

    async def test_keyboard_settings_and_pause_resume_edit_the_same_message(self):
        for callback_data, expected in (
            ('interval:300', {'interval:300', 'window:300', 'limit:2'}),
            ('window:120', {'interval:300', 'window:120', 'limit:2'}),
            ('limit:3', {'interval:300', 'window:120', 'limit:3'}),
        ):
            await self.press(callback_data)
            keyboard = self.query.edit_message_text.await_args.kwargs['reply_markup']
            self.assertEqual({button.callback_data for row in keyboard.inline_keyboard
                              for button in row if button.text.endswith(' ✓')}, expected)
        self.context.application.job_queue.run_repeating.assert_called_once()
        await self.press('pause')
        self.assertIn('بررسی خودکار: متوقف', self.query.edit_message_text.await_args.args[0])
        self.store.set('dry_run', 0)
        await self.press('resume')
        text = self.query.edit_message_text.await_args.args[0]
        self.assertIn('بررسی خودکار: فعال', text)
        self.assertIn('اجرایی (قطع خودکار)', text)
        self.message.reply_text.assert_not_awaited()

    async def test_check_callback_distinguishes_zero_from_missing_and_keeps_its_report(self):
        self.monitor.panel = SimpleNamespace(users=AsyncMock(return_value=[]))
        await self.press('check')
        self.message.reply_text.assert_not_awaited()
        progress, report = self.query.edit_message_text.await_args_list
        self.assertIn('در حال انجام است', progress.args[0])
        text = report.args[0]
        self.assertIn('کاربران مشمول بررسی: ۰', text)
        self.assertIn('بررسی‌شده: ۰ | بدون داده: ۰', text)
        self.assertIn('CPU ۰٫۰٪', text)
        self.assertIn('۴۸٫۴MB (۰٫۶٪)', text)
        self.assertIn('UTC\u2069', text)
        for call in (progress, report):
            self.assertEqual([len(row) for row in call.kwargs['reply_markup'].inline_keyboard], [3, 3, 2, 3, 2, 1])

    async def test_failed_scan_does_not_report_zero_users(self):
        self.monitor.panel = SimpleNamespace(users=AsyncMock(side_effect=PanelHTTPError('GET', '/api/users', 503)))
        await bot.perform_check(self.context.application)
        text = bot.current_status()
        self.assertIn('کاربران فعال (مشمول بررسی): نامشخص', text)
        self.assertIn('نتیجهٔ بررسی در دسترس نیست.', text)
        self.assertIn('خطاها: ۱', text)
        self.assertNotIn('بررسی‌شده:', text)

    async def test_missing_ram_does_not_display_a_zero_value(self):
        self.monitor.panel = SimpleNamespace(users=AsyncMock(return_value=[]))
        with patch.object(self.resources, '_ram', return_value=None):
            await bot.perform_check(self.context.application)
        text = bot.current_status()
        self.assertIn('حافظه (\u2066RAM\u2069): نامشخص', text)
        self.assertNotIn('میانگین حافظه', text)

    async def test_timezone_and_not_modified_response(self):
        scan = ScanSummary(time='2026-11-27T18:35:00+03:30', users=518, unknown=518, listed=True)
        self.monitor.last = bot._last_dashboard_scan = scan
        self.query.edit_message_text.side_effect = BadRequest('Message is not modified')
        await self.press('status')
        text = self.query.edit_message_text.await_args.args[0]
        self.assertIn('\u2066۲۰۲۶/۱۱/۲۷ ـ ۱۸:۳۵ UTC+۰۳:۳۰\u2069', text)
        self.assertIn('بررسی‌شده: ۰ | بدون داده: ۵۱۸', text)
        self.message.reply_text.assert_not_awaited()

    async def test_resources_and_help_still_open_their_own_views(self):
        for data, expected in (('resources', 'مصرف منابع بات'), ('help', 'دستورات مدیریت')):
            await self.press(data)
            self.assertIn(expected, self.query.edit_message_text.await_args.args[0])
        self.assertEqual(self.query.answer.await_count, 2)
        self.message.reply_text.assert_not_awaited()

    async def test_dashboard_sends_a_reply_when_the_source_cannot_be_edited(self):
        old = self.make_message()
        order = []
        replacement = self.make_message()

        async def send(*args, **kwargs):
            order.append('confirmed')
            return replacement

        self.send.side_effect = send
        old.delete.side_effect = lambda: order.append('deleted')
        self.query.edit_message_text.side_effect = BadRequest("Message can't be edited")
        await self.press('status', source=old)
        self.message.reply_text.assert_awaited_once()
        self.assertIn(f'<b>{bot.DASHBOARD_TITLE}</b>', self.message.reply_text.await_args.args[0])
        self.assertEqual(order, ['confirmed', 'deleted'])
        self.assertIs(bot.dashboard_session(self.update).message, replacement)
        await self.press('status', source=old)
        self.message.reply_text.assert_awaited_once()

    async def test_start_waits_for_telegram_to_confirm_before_deleting(self):
        previous = self.make_message()
        replacement = self.make_message()
        bot.dashboard_session(self.update).message = previous
        started, delivered = asyncio.Event(), asyncio.Event()

        async def send(*args, **kwargs):
            started.set()
            await delivered.wait()
            return replacement

        self.send.side_effect = send
        task = asyncio.create_task(bot.run_command(self.update, self.context, handler=bot.start))
        try:
            await asyncio.wait_for(started.wait(), timeout=2)
            previous.delete.assert_not_awaited()
            self.message.delete.assert_not_awaited()
        finally:
            delivered.set()
            await task
        previous.delete.assert_awaited_once()
        self.message.delete.assert_awaited_once()
        replacement.delete.assert_not_awaited()
        self.assertIs(bot.dashboard_session(self.update).message, replacement)

    async def test_prompt_invalid_retry_and_successful_text_submission(self):
        self.context.args = []
        await bot.run_command(self.update, self.context, handler=bot.limit_command)
        session = bot.dashboard_session(self.update)
        original_prompt = session.message
        self.assertEqual(session.pending, 'limit')
        wrong = await self.type_message('abc')
        wrong.delete.assert_awaited_once()
        original_prompt.delete.assert_awaited_once()
        self.assertEqual(session.pending, 'limit')
        retry = session.message
        markup = self.send.await_args.kwargs['reply_markup']
        self.assertEqual(markup.inline_keyboard[0][0].callback_data, 'cancel_input')
        correct = await self.type_message('۳')
        self.assertIsNone(session.pending)
        self.assertEqual(self.store.number('limit'), 3)
        retry.delete.assert_awaited_once()
        correct.delete.assert_awaited_once()
        self.assertEqual(len(self.send.await_args.kwargs['reply_markup'].inline_keyboard), 6)

    async def test_failed_replacement_keeps_both_prompt_and_admin_input(self):
        self.context.args = []
        await bot.run_command(self.update, self.context, handler=bot.limit_command)
        session = bot.dashboard_session(self.update)
        old = session.message
        self.send.side_effect = NetworkError('Delivery outcome unknown')
        with self.assertLogs('pg_guard', 'ERROR'):
            incoming = await self.type_message('wrong')
        self.assertEqual(session.pending, 'limit')
        self.assertIs(session.message, old)
        old.delete.assert_not_awaited()
        incoming.delete.assert_not_awaited()
        self.assertEqual(self.send.await_count, 2)

    async def test_unsupported_private_input_is_cleaned_only_for_admins(self):
        self.update.effective_user.id = 999
        unapproved = await self.type_message('unknown')
        self.send.assert_not_awaited()
        unapproved.delete.assert_not_awaited()
        self.update.effective_user.id = 101
        approved = await self.type_message('/unknown')
        self.assertIn('پشتیبانی نمی‌شود', self.send.await_args.args[0])
        approved.delete.assert_awaited_once()

    async def test_cancel_button_preserves_the_message_and_restores_the_menu(self):
        self.context.args = []
        await bot.run_command(self.update, self.context, handler=bot.limit_command)
        session = bot.dashboard_session(self.update)
        prompt = session.message
        await self.press('cancel_input')
        self.assertIsNone(session.pending)
        self.assertIs(session.message, prompt)
        prompt.delete.assert_not_awaited()
        self.send.assert_awaited_once()
        self.assertEqual(len(self.query.edit_message_text.await_args.kwargs['reply_markup'].inline_keyboard), 6)

    async def test_delete_failure_keeps_the_confirmed_replacement(self):
        previous = self.make_message()
        previous.delete.side_effect = BadRequest('Message cannot be deleted')
        session = bot.dashboard_session(self.update)
        session.message = previous
        with self.assertLogs('pg_guard', 'ERROR'):
            await bot.run_command(self.update, self.context, handler=bot.start)
        self.assertIsNot(session.message, previous)
        session.message.delete.assert_not_awaited()
        self.message.delete.assert_awaited_once()
        self.send.assert_awaited_once()

    async def test_rate_limited_edit_does_not_send_or_consume_sponsor_delivery(self):
        self.sponsor_settings.return_value = ('Sponsor copy', '')
        self.query.edit_message_text.side_effect = RetryAfter(5)
        with self.assertLogs('pg_guard', 'ERROR'):
            await self.press('resources')
        self.send.assert_not_awaited()
        self.assertEqual(bot._sponsor_report_until, {})

    async def test_repeated_scan_and_late_result_do_not_overwrite_a_new_view(self):
        started, finish = asyncio.Event(), asyncio.Event()

        async def users():
            started.set()
            await finish.wait()
            return []

        self.monitor.panel = SimpleNamespace(users=AsyncMock(side_effect=users))
        await self.press('check', wait=False)
        try:
            await asyncio.wait_for(started.wait(), timeout=2)
            await self.press('check', wait=False)
            self.assertIn('در حال انجام است', self.query.answer.await_args.kwargs['text'])
            self.assertEqual(len(self.tasks), 1)
            await self.press('help')
        finally:
            finish.set()
            await asyncio.gather(*self.tasks)
        self.assertEqual(self.query.edit_message_text.await_count, 2)
        self.assertIn('دستورات مدیریت', self.query.edit_message_text.await_args.args[0])
        self.assertTrue(self.monitor.last.listed)
        self.send.assert_not_awaited()

    async def test_separate_admin_dashboards_and_notifications_stay_independent(self):
        await bot.run_command(self.update, self.context, handler=bot.start)
        first = bot.dashboard_session(self.update).message
        with patch.object(bot, 'ADMIN_IDS', {101, 102}):
            other = SimpleNamespace(effective_user=SimpleNamespace(id=102),
                                    effective_chat=SimpleNamespace(id=102, type='private'),
                                    effective_message=self.make_message(chat_id=102), callback_query=None)
            self.send.side_effect = None
            self.send.return_value = self.make_message(chat_id=102)
            await bot.run_command(other, self.context, handler=bot.start)
            second = bot.dashboard_session(other).message
            self.context.application.bot.send_message = AsyncMock()
            await bot.notify_admins(self.context.application, 'Independent alert')
            self.assertEqual(self.context.application.bot.send_message.await_count, 2)
        self.assertIs(bot.dashboard_session(self.update).message, first)
        self.assertIs(bot.dashboard_session(other).message, second)
        first.delete.assert_not_awaited()
        second.delete.assert_not_awaited()

    async def test_sponsor_suffix_is_identical_for_plain_and_linked_sponsors(self):
        for link in ('', 'https://example.test/?a=1&b=2'):
            with self.subTest(link=link):
                self.sponsor_settings.return_value = ('Example <&>', link)
                await bot.reply(self.update, 'plain', bot.menu())
                original = self.message.reply_text.await_args
                suffix = original.args[0][len('plain'):]
                await bot.start(self.update, self.context)
                dashboard = self.message.reply_text.await_args
                self.assertTrue(dashboard.args[0].endswith(suffix))
                self.assertEqual(dashboard.kwargs['link_preview_options'], original.kwargs['link_preview_options'])
                await self.press('status')
                self.assertTrue(self.query.edit_message_text.await_args.args[0].endswith(suffix))
                self.update.callback_query = None

    async def test_callback_still_requires_authorization(self):
        self.update.effective_user.id = 102
        await self.press('limit:3')
        self.assertEqual(self.store.number('limit'), 2)
        self.query.answer.assert_not_awaited()
        self.query.edit_message_text.assert_not_awaited()

    async def test_callback_cannot_adopt_an_unrelated_message(self):
        self.context.bot = SimpleNamespace(id=500)
        source = Message(50, datetime.now(timezone.utc), Chat(101, 'private'),
                         from_user=User(101, 'Admin', False))
        await self.press('limit:3', source=source)
        self.query.answer.assert_awaited_once()
        self.query.edit_message_text.assert_not_awaited()
        self.assertEqual(self.store.number('limit'), 2)
        self.assertIsNone(bot.dashboard_session(self.update).message)

    async def test_busy_scan_does_not_create_metrics_change_dashboard_or_alert_admins(self):
        previous = ScanSummary(users=5, listed=True)
        self.monitor.last = bot._last_dashboard_scan = previous
        with patch.object(bot, 'notify_admins', new_callable=AsyncMock) as alert:
            async with self.monitor.lock:
                await self.press('check')
                await bot.scheduled(self.context)
            alert.assert_not_awaited()
        self.message.reply_text.assert_not_awaited()
        self.assertEqual(self.query.edit_message_text.await_args.args[0], bot.SCAN_BUSY)
        self.assertIs(self.monitor.last, previous)
        self.assertIsNone(self.resources.last())

    async def test_manual_partial_scan_reports_real_counts_and_actual_status(self):
        users = [{'id': 1, 'username': 'alice', 'status': 'active'},
                 {'id': 2, 'username': 'bob', 'status': 'active'}]
        self.monitor.panel = SimpleNamespace(
            users=AsyncMock(return_value=users),
            online_ips=AsyncMock(side_effect=[({'192.0.2.1'}, 1), PanelHTTPError('GET', '/nodes', 403)]),
        )
        await self.press('check')
        message = self.query.edit_message_text.await_args.args[0]
        self.assertIn('بخشی از بررسی کاربران ناموفق بود', message)
        self.assertIn('بررسی‌شده: ۱ | بدون داده: ۰', message)
        self.assertIn('دریافت آدرس‌های IP از نودها', message)
        self.assertIn('۴۰۳', message)
        self.assertIn('<b>زمان:</b>', message)

    async def test_automatic_deduplication_keeps_all_failures_in_server_log(self):
        failures = [PanelHTTPError('GET', '/api/users', code) for code in (503, 401, 503)]
        self.monitor.panel = SimpleNamespace(users=AsyncMock(side_effect=failures))
        with patch.object(bot, 'notify_admins', new_callable=AsyncMock) as alert:
            with self.assertLogs('guard', 'ERROR') as records:
                for _ in failures:
                    await bot.scheduled(self.context)
            self.assertEqual(alert.await_count, 2)
        self.assertEqual(len(records.records), 3)
        self.assertEqual(sum('code=503' in entry for entry in records.output), 2)

    async def test_skipped_and_no_data_are_not_operation_failures(self):
        await self.press('check')
        self.assertIn('تنظیمات پنل وارد نشده است', self.query.edit_message_text.await_args.args[0])
        self.assertIsNone(bot._last_dashboard_scan)
        self.monitor.panel = SimpleNamespace(
            users=AsyncMock(return_value=[{'id': 1, 'username': 'alice', 'status': 'active'}]),
            online_ips=AsyncMock(return_value=(set(), 0)),
        )
        await self.press('check')
        message = self.query.edit_message_text.await_args.args[0]
        self.assertIn('بررسی‌شده: ۰ | بدون داده: ۱', message)
        self.assertNotIn('ناموفق', message)
        self.assertIn('Xray', message)

    async def test_diagnostic_notifications_go_only_to_configured_user_ids(self):
        self.context.application.bot.send_message = AsyncMock()
        with patch.object(bot, 'ADMIN_IDS', {101, 102, -100987}):
            await bot.notify_admins(self.context.application, '<b>diagnostic</b>', html=True)
        delivered = self.context.application.bot.send_message.await_args_list
        self.assertEqual({call.kwargs['chat_id'] for call in delivered}, {101, 102})

    async def test_single_user_error_reports_its_stage_and_never_echoes_credentials(self):
        failure = PanelHTTPError('GET', '/api/user/example', 401)
        failure.__cause__ = RuntimeError('Authorization: Bearer private-value')
        panel = SimpleNamespace(user=AsyncMock(side_effect=failure))
        self.context.args = ['example']
        with patch.object(bot, 'PANEL', panel), self.assertLogs('pg_guard', 'ERROR') as records:
            await bot.one_user(self.update, self.context)
        message = self.message.reply_text.await_args.args[0]
        self.assertIn('بررسی کاربر ناموفق بود', message)
        self.assertIn('دریافت حساب کاربر از پنل', message)
        for output in (message, '\n'.join(records.output)):
            self.assertNotIn('private-value', output)

    async def test_sponsor_placement_respects_explicit_views_and_setting_confirmations(self):
        self.sponsor_settings.return_value = ('Sponsor copy', '')
        await bot.resources_command(self.update, self.context)
        for view in (bot.start, bot.status, bot.help_command):
            await view(self.update, self.context)
            message = self.message.reply_text.await_args.args[0]
            self.assertEqual(message.count('<b>SPONSOR</b>'), 1)
            self.assertTrue(message.endswith('\nSponsor copy'))
        self.sponsor_settings.reset_mock()
        for data in ('limit:3', 'window:300', 'interval:120', 'pause', 'resume'):
            await self.press(data)
            self.assertNotIn('SPONSOR', self.query.edit_message_text.await_args.args[0])
        self.sponsor_settings.assert_not_awaited()

    async def test_manual_and_resource_reports_share_thirty_minute_window(self):
        self.sponsor_settings.return_value = ('Sponsor copy', 'https://example.test')
        self.monitor.panel = SimpleNamespace(users=AsyncMock(return_value=[]))
        before = time.monotonic()
        await self.press('check')
        call = self.query.edit_message_text.await_args
        self.assertIn('<b>نتیجهٔ بررسی کاربران</b>', call.args[0])
        self.assertTrue(call.args[0].endswith('<a href="https://example.test">Sponsor copy</a>'))
        self.assertIsNotNone(call.kwargs['reply_markup'])
        deadline = bot._sponsor_report_until[(101, 101)]
        self.assertGreaterEqual(deadline, before + 1800)
        self.assertLessEqual(deadline, time.monotonic() + 1800)
        await bot.resources_command(self.update, self.context)
        self.assertNotIn('SPONSOR', self.message.reply_text.await_args.args[0])
        bot._sponsor_report_until[(101, 101)] = time.monotonic() - 1
        await bot.resources_command(self.update, self.context)
        self.assertIn('<b>SPONSOR</b>', self.message.reply_text.await_args.args[0])
        await self.press('check')
        self.assertNotIn('SPONSOR', self.query.edit_message_text.await_args.args[0])

    async def test_concurrent_requests_claim_once_and_only_count_successful_delivery(self):
        self.sponsor_settings.return_value = ('Sponsor copy', '')
        sending = asyncio.Event()
        finish = asyncio.Event()
        delivered = []

        async def send(text, **kwargs):
            if '<b>SPONSOR</b>' in text:
                sending.set()
                await finish.wait()
            delivered.append(text)
            return await self.confirm_delivery()

        self.message.reply_text.side_effect = send
        first = asyncio.create_task(bot.resources_command(self.update, self.context))
        second = None
        try:
            await asyncio.wait_for(sending.wait(), timeout=2)
            self.assertEqual(bot._sponsor_report_until, {})
            second = asyncio.create_task(bot.resources_command(self.update, self.context))
            await asyncio.sleep(0)
        finally:
            finish.set()
            await first
            if second:
                await second
        self.assertEqual(sum('<b>SPONSOR</b>' in text for text in delivered), 1)
        self.assertEqual(len(delivered), 2)
        self.assertIn((101, 101), bot._sponsor_report_until)

    async def test_cooldown_is_scoped_to_admin_and_chat(self):
        self.sponsor_settings.return_value = ('Sponsor copy', '')
        with patch.object(bot, 'ADMIN_IDS', {101, 102}):
            for user, chat in ((101, 101), (101, 102), (102, 102)):
                self.update.effective_user.id = user
                self.update.effective_chat.id = chat
                await bot.resources_command(self.update, self.context)
                self.assertIn('<b>SPONSOR</b>', self.message.reply_text.await_args.args[0])
        self.assertEqual(set(bot._sponsor_report_until), {(101, 101), (101, 102), (102, 102)})

    async def test_hidden_sponsor_and_failed_sponsor_delivery_do_not_consume_cooldown(self):
        await bot.resources_command(self.update, self.context)
        self.assertNotIn('SPONSOR', self.message.reply_text.await_args.args[0])
        self.sponsor_settings.side_effect = RuntimeError('Sponsor service failure')
        await bot.resources_command(self.update, self.context)
        self.assertNotIn('SPONSOR', self.message.reply_text.await_args.args[0])
        self.sponsor_settings.side_effect = None
        self.sponsor_settings.return_value = ('Sponsor copy', '')
        self.message.reply_text.side_effect = [BadRequest('Telegram rejected sponsor message'), None]
        await bot.resources_command(self.update, self.context)
        self.assertNotIn('SPONSOR', self.message.reply_text.await_args.args[0])
        self.assertEqual(bot._sponsor_report_until, {})
        self.message.reply_text.side_effect = self.confirm_delivery
        await bot.resources_command(self.update, self.context)
        self.assertIn('<b>SPONSOR</b>', self.message.reply_text.await_args.args[0])

    async def test_sponsor_is_not_added_twice_to_an_existing_message(self):
        self.sponsor_settings.return_value = ('Sponsor copy', '')
        existing = 'Example\n\n➖➖➖ SPONSOR ➖➖➖\nExisting sponsor'
        await bot.send_sponsored(self.update, existing, limited=True)
        self.assertEqual(self.message.reply_text.await_args.args[0], existing)
        self.sponsor_settings.assert_not_awaited()

    async def test_busy_failed_no_data_and_automatic_scans_do_not_render_sponsor(self):
        self.sponsor_settings.return_value = ('Sponsor copy', '')
        async with self.monitor.lock:
            await bot.check_command(self.update, self.context)
        await bot.check_command(self.update, self.context)  # Panel is not configured.
        users = [{'id': 1, 'username': 'alice', 'status': 'active'}]
        self.monitor.panel = SimpleNamespace(
            users=AsyncMock(return_value=users), online_ips=AsyncMock(return_value=(set(), 0)),
        )
        await bot.check_command(self.update, self.context)
        self.monitor.panel.users.side_effect = PanelHTTPError('GET', '/api/users', 503)
        with self.assertLogs('guard', 'ERROR'), patch.object(bot, 'notify_admins', new_callable=AsyncMock) as alert:
            await bot.check_command(self.update, self.context)
            await bot.scheduled(self.context)
        self.assertNotIn('SPONSOR', alert.await_args.args[1])
        for call in self.message.reply_text.await_args_list:
            self.assertNotIn('SPONSOR', call.args[0])
        self.sponsor_settings.assert_not_awaited()
