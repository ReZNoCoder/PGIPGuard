import asyncio
import re
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from telegram import Chat, InlineKeyboardButton, InlineKeyboardMarkup, Message, User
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
                                      effective_chat=SimpleNamespace(type='private', id=101, send_message=AsyncMock(
                                          return_value=SimpleNamespace(message_id=3, chat_id=101))),
                                      effective_message=SimpleNamespace(message_id=1, chat_id=101,
                                                                         from_user=User(101, 'Admin', False),
                                                                         reply_text=self.reply, delete=AsyncMock()),
                                      callback_query=None)
        patches = patch.multiple(bot, STORE=self.store, PANEL=self.old_panel,
                                 MONITOR=self.monitor, ADMIN_IDS={101}, _dashboards={})
        patches.start()
        self.addCleanup(patches.stop)

    async def test_settings_require_an_admin_in_private_chat(self):
        self.update.effective_chat.type = 'group'
        context = SimpleNamespace(args=['https://new.example.test', 'admin', 'test-password'])
        await bot.setpanel_command(self.update, context)
        self.update.effective_chat.type = 'private'
        self.update.effective_user.id = 102
        await bot.setpanel_command(self.update, context)
        self.store.set_panel_config.assert_not_called()
        self.reply.assert_not_awaited()

    async def test_invalid_url_leaves_previous_configuration_in_place(self):
        context = SimpleNamespace(args=['http://localhost.example.test', 'admin', 'test-password'])
        await bot.setpanel_command(self.update, context)
        self.store.set_panel_config.assert_not_called()
        self.assertIs(bot.PANEL, self.old_panel)
        self.assertIs(bot.MONITOR, self.monitor)
        self.old_panel.close.assert_not_awaited()
        self.assertIn('تنظیم پنل ناموفق بود', self.update.effective_chat.send_message.await_args.args[0])

    async def test_active_scan_keeps_its_panel_connection(self):
        context = SimpleNamespace(args=['https://new.example.test', 'admin', 'test-password'])
        async with self.monitor.lock:
            await bot.setpanel_command(self.update, context)
        self.store.set_panel_config.assert_not_called()
        self.old_panel.close.assert_not_awaited()

    async def test_valid_settings_are_applied_and_close_the_old_client(self):
        new_panel = AsyncMock(base_url='https://new.example.test')
        context = SimpleNamespace(args=['https://new.example.test/dashboard/', 'admin', 'a', 'password'])
        self.update.effective_message.text = '/setpanel@PGIPGuard https://new.example.test/dashboard/ admin a  password'
        with patch.object(bot, 'PasarGuard', return_value=new_panel) as client:
            await bot.setpanel_command(self.update, context)
        client.assert_called_once_with('https://new.example.test/dashboard/', username='admin', password='a  password')
        new_panel.authenticate.assert_awaited_once()
        self.store.set_panel_config.assert_called_once_with('https://new.example.test', 'admin', 'a  password')
        self.assertIs(bot.PANEL, new_panel)
        self.assertIs(bot.MONITOR.panel, new_panel)
        self.old_panel.close.assert_awaited_once()

    async def test_invalid_login_keeps_the_previous_connection_and_redacts_credentials(self):
        new_panel = AsyncMock()
        new_panel.authenticate.side_effect = PanelHTTPError('POST', '/api/admin/token', 401)
        with patch.object(bot, 'PasarGuard', return_value=new_panel), self.assertLogs('pg_guard', 'ERROR') as logs:
            await bot.setpanel_command(self.update, SimpleNamespace(args=['https://new.example.test', 'admin', 'private!!']))
        self.store.set_panel_config.assert_not_called()
        self.assertIs(bot.PANEL, self.old_panel)
        new_panel.close.assert_awaited_once()
        output = self.update.effective_chat.send_message.await_args.args[0]
        self.assertIn('ورود مدیر به پنل', output)
        self.assertNotIn('private!!', output + '\n'.join(logs.output))

    async def test_panel_command_never_echoes_credentials(self):
        self.store.panel_config.return_value = ('https://new.example.test/?key=legacy-key', 'user-secret', 'password-secret', 'key-secret')
        await bot.panel_command(self.update, None)
        for secret in ('user-secret', 'password-secret', 'key-secret', 'legacy-key'):
            self.assertNotIn(secret, self.reply.await_args.args[0])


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
        self.report = AsyncMock(side_effect=self.confirm_delivery)
        self.message = self.make_message(admin=True)
        self.query = SimpleNamespace(data='', answer=AsyncMock(), edit_message_text=AsyncMock())
        self.update = SimpleNamespace(effective_user=SimpleNamespace(id=101),
                                      effective_chat=SimpleNamespace(type='private', id=101, send_message=self.report),
                                      effective_message=self.message, callback_query=None)
        self.context = SimpleNamespace(application=Mock())
        self.context.application.job_queue.get_jobs_by_name.return_value = ()
        self.tasks = []
        self.context.application.create_task.side_effect = self.create_task

    def make_message(self, text=None, chat_id=101, *, admin=False, reply_markup=None):
        self.message_id += 1
        return SimpleNamespace(message_id=self.message_id, chat_id=chat_id, text=text,
                               reply_text=self.send, edit_text=AsyncMock(), delete=AsyncMock(),
                               from_user=User(chat_id, 'Admin', False) if admin else User(500, 'PGIPGuard', True),
                               reply_markup=reply_markup)

    async def confirm_delivery(self, *args, **kwargs):
        return self.make_message(chat_id=self.update.effective_chat.id, reply_markup=kwargs.get('reply_markup'))

    def create_task(self, coro, **kwargs):
        task = asyncio.create_task(coro)
        self.tasks.append(task)
        return task

    async def press(self, data, *, wait=True, source=None, legacy=False):
        before = len(self.tasks)
        self.query.data = data if legacy or data.startswith(bot.MANAGEMENT_PREFIX) else bot.MANAGEMENT_PREFIX + data
        event = SimpleNamespace(**vars(self.update))
        event.callback_query = self.query
        event.effective_message = (source or bot.dashboard_session(self.update).message
                                   or self.make_message(reply_markup=bot.menu()))
        await bot.callback(event, self.context)
        if wait and len(self.tasks) > before:
            await self.tasks[-1]

    def editor(self):
        return bot.dashboard_session(self.update).message.edit_text

    async def type_message(self, text):
        event = SimpleNamespace(**vars(self.update))
        event.effective_message = self.make_message(text, self.update.effective_chat.id, admin=True)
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
            self.assertEqual({button.callback_data.removeprefix(bot.MANAGEMENT_PREFIX) for row in keyboard.inline_keyboard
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
        old = self.make_message(reply_markup=bot.menu())
        saved = self.make_message()
        refreshed = self.make_message(reply_markup=bot.menu())
        self.report.return_value = saved
        self.report.side_effect = None

        async def send_dashboard(*args, **kwargs):
            old.delete.assert_not_awaited()
            self.report.assert_awaited_once()
            self.assertIs(bot.dashboard_session(self.update).message, old)
            return refreshed

        self.send.side_effect = send_dashboard
        await self.press('check', source=old)
        self.query.edit_message_text.assert_awaited_once()
        progress = self.query.edit_message_text.await_args
        report = self.report.await_args
        self.assertIn('در حال انجام است', progress.args[0])
        text = report.args[0]
        self.assertIn('کاربران مشمول بررسی: ۰', text)
        self.assertIn('بررسی‌شده: ۰ | بدون داده: ۰', text)
        self.assertIn('CPU ۰٫۰٪', text)
        self.assertIn('۴۸٫۴MB (۰٫۶٪)', text)
        self.assertIn('UTC\u2069', text)
        self.assertIsNone(report.kwargs.get('reply_markup'))
        for call in (progress, self.send.await_args):
            self.assertEqual([len(row) for row in call.kwargs['reply_markup'].inline_keyboard], [3, 3, 2, 3, 2, 1])
        self.assertIs(bot.dashboard_session(self.update).message, refreshed)
        old.delete.assert_awaited_once()
        await self.press('status')
        saved.delete.assert_not_awaited()
        saved.edit_text.assert_not_awaited()

    async def test_failed_scan_does_not_report_zero_users(self):
        self.monitor.panel = SimpleNamespace(users=AsyncMock(side_effect=PanelHTTPError('GET', '/api/users', 503)))
        await bot.perform_check(self.context.application)
        text = bot.current_status()
        self.assertIn('کاربران فعال (مشمول بررسی): نامشخص', text)
        self.assertIn('نتیجهٔ بررسی در دسترس نیست.', text)
        self.assertIn('خطاها: ۱', text)
        self.assertNotIn('بررسی‌شده:', text)

    async def test_scan_delivery_failure_leaves_the_previous_dashboard_and_admin_command(self):
        self.monitor.panel = SimpleNamespace(users=AsyncMock(return_value=[]))
        for failing in (self.report, self.send):
            with self.subTest(failing='report' if failing is self.report else 'dashboard'):
                previous = self.make_message(reply_markup=bot.menu())
                command = self.make_message('/check', admin=True)
                self.update.effective_message = command
                session = bot.dashboard_session(self.update)
                session.message = previous
                saved = self.make_message()
                self.report.reset_mock(side_effect=True)
                self.report.return_value = saved
                self.send.reset_mock(side_effect=True)
                failing.side_effect = NetworkError('Delivery outcome unknown')
                with self.assertLogs('pg_guard', 'ERROR'):
                    await bot.run_command(self.update, self.context, handler=bot.check_command)
                    await self.tasks[-1]
                previous.edit_text.assert_awaited_once()
                previous.delete.assert_not_awaited()
                command.delete.assert_not_awaited()
                saved.delete.assert_not_awaited()
                self.assertIs(session.message, previous)
                self.assertEqual(self.send.await_count, int(failing is self.send))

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
        for data, expected in (('resources', 'مصرف منابع بات'), ('help', bot.HELP_TITLE)):
            await self.press(data)
            self.assertIn(expected, self.query.edit_message_text.await_args.args[0])
        self.assertEqual(self.query.answer.await_count, 2)
        self.message.reply_text.assert_not_awaited()

    def help_button(self, page):
        markup = self.query.edit_message_text.await_args.kwargs['reply_markup']
        return next(button.callback_data for row in markup.inline_keyboard for button in row
                    if button.callback_data.endswith(f':{page}'))

    async def test_help_categories_edit_the_dashboard_and_restore_its_original_keyboard(self):
        await self.press('help')
        initial = bot.dashboard_session(self.update).message
        markup = self.query.edit_message_text.await_args.kwargs['reply_markup']
        self.assertEqual([len(row) for row in markup.inline_keyboard], [2, 2, 2, 1])
        self.assertIn(f'<b>{bot.HELP_TITLE}</b>', self.query.edit_message_text.await_args.args[0])
        commands = set()
        for page, (title, _, _) in bot.HELP_CATEGORIES.items():
            with self.subTest(page=page):
                button = self.help_button(page)
                self.assertLessEqual(len(button.encode()), 64)
                await self.press(button)
                rendered = self.query.edit_message_text.await_args
                self.assertIn(f'<b>{title}</b>', rendered.args[0])
                self.assertEqual(rendered.kwargs['parse_mode'], 'HTML')
                self.assertLess(len(rendered.args[0]), 4096)
                examples = re.findall(r'^\u2066<code>(/[^<]+)</code>\u2069$', rendered.args[0], re.MULTILINE)
                self.assertTrue(examples)
                commands.update(example[1:].split()[0] for example in examples)
                keyboard = rendered.kwargs['reply_markup'].inline_keyboard
                self.assertEqual([row[0].callback_data.split(':')[-1] for row in keyboard], ['guide', 'home'])
                self.assertEqual([len(row) for row in keyboard], [1, 1])
                await self.press(self.help_button('guide'))
                self.assertIn(bot.HELP_TITLE, self.query.edit_message_text.await_args.args[0])
        self.assertEqual(commands, set(bot.COMMANDS))
        for page in ('guide', 'status'):
            if page != 'guide':
                await self.press('help')
                await self.press(self.help_button(page))
            await self.press(self.help_button('home'))
            dashboard = self.query.edit_message_text.await_args
            for title in (bot.DASHBOARD_TITLE, *bot.DASHBOARD_HEADINGS):
                self.assertIn(f'<b>{title}</b>', dashboard.args[0])
            self.assertEqual(dashboard.kwargs['reply_markup'], bot.menu())
        self.assertIs(bot.dashboard_session(self.update).message, initial)
        self.send.assert_not_awaited()
        initial.delete.assert_not_awaited()

    async def test_help_acknowledges_old_buttons_without_reopening_pages_or_changing_settings(self):
        await self.press('help')
        old_ip = self.help_button('ip')
        await self.press(old_ip)
        old_back = self.help_button('guide')
        await self.press(old_back)
        edits = self.query.edit_message_text.await_count
        answers = self.query.answer.await_count
        for stale in (old_ip, old_back, 'limit:3'):
            await self.press(stale)
        self.assertEqual(self.query.edit_message_text.await_count, edits)
        self.assertEqual(self.query.answer.await_count, answers + 3)
        self.assertEqual(self.store.number('limit'), 2)
        self.send.assert_not_awaited()

    async def test_help_can_resume_from_the_existing_message_after_a_restart(self):
        self.context.bot = SimpleNamespace(id=500)
        markup = bot.help_keyboard('guide')
        source = Message(50, datetime.now(timezone.utc), Chat(101, 'private'),
                         from_user=User(500, 'PGIPGuard', True), reply_markup=markup)
        await self.press(markup.inline_keyboard[0][0].callback_data, source=source)
        self.assertIn('<code>/status</code>', self.query.edit_message_text.await_args.args[0])
        self.assertIs(bot.dashboard_session(self.update).message, source)
        self.send.assert_not_awaited()

    async def test_help_replacement_is_delivered_before_the_previous_message_is_deleted(self):
        await self.press('help')
        previous = bot.dashboard_session(self.update).message
        category = self.help_button('status')
        replacement = self.make_message()
        self.query.edit_message_text.side_effect = BadRequest("Message can't be edited")

        async def confirm(*args, **kwargs):
            previous.delete.assert_not_awaited()
            return replacement

        self.send.side_effect = confirm
        await self.press(category)
        previous.delete.assert_awaited_once()
        self.assertIs(bot.dashboard_session(self.update).message, replacement)
        back = self.send.await_args.kwargs['reply_markup'].inline_keyboard[0][0].callback_data
        self.query.edit_message_text.side_effect = None
        edits = self.query.edit_message_text.await_count
        await self.press(back, source=previous)
        self.assertEqual(self.query.edit_message_text.await_count, edits)
        await self.press(back, source=replacement)
        self.assertIn(bot.HELP_TITLE, self.query.edit_message_text.await_args.args[0])
        self.send.assert_awaited_once()

    async def test_help_requires_a_private_authorized_administrator(self):
        await self.press('help')
        category = self.help_button('users')
        self.query.answer.reset_mock()
        self.query.edit_message_text.reset_mock()
        self.sponsor_settings.reset_mock()
        for user_id, chat_type in ((102, 'private'), (101, 'group')):
            self.update.effective_user.id = user_id
            self.update.effective_chat.type = chat_type
            await self.press(category)
            await bot.run_command(self.update, self.context, handler=bot.help_command)
        self.query.answer.assert_not_awaited()
        self.query.edit_message_text.assert_not_awaited()
        self.sponsor_settings.assert_not_awaited()
        self.send.assert_not_awaited()

    async def test_help_preserves_the_dynamic_sponsor_only_on_the_landing_page(self):
        link = 'https://example.test/?a=1&b=2'
        self.sponsor_settings.return_value = ('Copy <&>', link)
        self.store.set_panel_config('https://private-panel.example.test', 'private-admin', 'private-password')
        await bot.run_command(self.update, self.context, handler=bot.help_command)
        landing = self.send.await_args.args[0]
        suffix = '\n\n➖➖➖ <b>SPONSOR</b> ➖➖➖\n<a href="https://example.test/?a=1&amp;b=2">Copy &lt;&amp;&gt;</a>'
        self.assertTrue(landing.endswith(suffix))
        markup = self.send.await_args.kwargs['reply_markup']
        self.sponsor_settings.reset_mock()
        await self.press(markup.inline_keyboard[2][0].callback_data)
        category = self.query.edit_message_text.await_args.args[0]
        self.assertIn('<code>/setpanel url username password</code>', category)
        for private in ('SPONSOR', 'Copy', 'private-panel.example.test', 'private-admin', 'private-password'):
            self.assertNotIn(private, category)
        self.sponsor_settings.assert_not_awaited()
        await self.press(self.help_button('guide'))
        self.assertTrue(self.query.edit_message_text.await_args.args[0].endswith(suffix))
        self.assertEqual(bot._sponsor_report_until, {})

    async def test_dashboard_sends_a_reply_when_the_source_cannot_be_edited(self):
        old = self.make_message(reply_markup=bot.menu())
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
        self.assertEqual(markup.inline_keyboard[0][0].callback_data, 'pg:cancel_input')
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
        self.assertIn(bot.HELP_TITLE, self.query.edit_message_text.await_args.args[0])
        self.assertTrue(self.monitor.last.listed)
        self.assertIn('نتیجهٔ بررسی کاربران', self.report.await_args.args[0])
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
        self.report.assert_not_awaited()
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
        message = self.report.await_args.args[0]
        self.assertIsNone(self.report.await_args.kwargs.get('reply_markup'))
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
        message = self.report.await_args.args[0]
        self.assertIn('بررسی‌شده: ۰ | بدون داده: ۱', message)
        self.assertNotIn('ناموفق', message)
        self.assertIn('Xray', message)

    async def test_diagnostic_notifications_go_only_to_configured_user_ids(self):
        self.context.application.bot.send_message = AsyncMock()
        with patch.object(bot, 'ADMIN_IDS', {101, 102, -100987}):
            await bot.notify_admins(self.context.application, '<b>diagnostic</b>', html=True)
        delivered = self.context.application.bot.send_message.await_args_list
        self.assertEqual({call.kwargs['chat_id'] for call in delivered}, {101, 102})
        self.assertTrue(all(call.kwargs.get('reply_markup') is None for call in delivered))

    async def test_restart_does_not_adopt_legacy_reports_or_notifications(self):
        legacy_markup = InlineKeyboardMarkup([[InlineKeyboardButton('وضعیت', callback_data='status')]])
        notice = self.make_message('Critical notification')
        legacy_report = self.make_message('Previous scan report', reply_markup=legacy_markup)
        await bot.notify_admins(SimpleNamespace(bot=SimpleNamespace(send_message=AsyncMock(return_value=notice))),
                                'Critical notification')
        bot._dashboards.clear()
        await self.press('status', source=legacy_report, legacy=True)
        await self.press('status', source=notice)
        self.assertIsNone(bot.dashboard_session(self.update).message)
        self.query.edit_message_text.assert_not_awaited()
        await bot.run_command(self.update, self.context, handler=bot.start)
        await self.press('status')
        self.query.edit_message_text.assert_awaited_once()
        for permanent in (notice, legacy_report):
            permanent.delete.assert_not_awaited()
            permanent.edit_text.assert_not_awaited()

    async def test_error_from_text_input_preserves_diagnostic_and_replaces_only_temporary_messages(self):
        self.context.args = []
        await bot.run_command(self.update, self.context, handler=bot.setpanel_command)
        session = bot.dashboard_session(self.update)
        prompt = session.message
        diagnostic = self.make_message()
        self.report.return_value = diagnostic
        self.report.side_effect = None
        with self.assertLogs('pg_guard', 'ERROR'):
            user_input = await self.type_message('http://panel.example.test admin private-password')
        text = self.report.await_args.args[0]
        for field in ('دلیل خطا', 'مرحله', 'زمان', 'راهکار پیشنهادی'):
            self.assertIn(field, text)
        self.assertNotIn('private-password', text)
        self.assertIsNone(self.report.await_args.kwargs.get('reply_markup'))
        self.assertEqual(session.pending, 'setpanel')
        self.assertIsNot(session.message, diagnostic)
        prompt.delete.assert_awaited_once()
        user_input.delete.assert_awaited_once()
        await self.press('cancel_input')
        diagnostic.delete.assert_not_awaited()
        diagnostic.edit_text.assert_not_awaited()

    async def test_user_reactivation_is_preserved_without_a_keyboard(self):
        self.store.block(42, 'alice', {'192.0.2.1'}, 1)
        self.monitor.panel = SimpleNamespace(
            user=AsyncMock(return_value={'id': 42, 'status': 'disabled'}), enable=AsyncMock(),
        )
        report = self.make_message()
        self.report.return_value = report
        self.report.side_effect = None
        self.context.args = ['alice']
        await bot.run_command(self.update, self.context, handler=bot.enable_command)
        self.monitor.panel.enable.assert_awaited_once_with('alice', uid=42)
        self.assertIn('alice', self.report.await_args.args[0])
        self.assertIsNone(self.report.await_args.kwargs.get('reply_markup'))
        self.assertIsNot(bot.dashboard_session(self.update).message, report)
        self.message.delete.assert_awaited_once()
        await self.press('status')
        report.delete.assert_not_awaited()

    async def test_single_user_error_reports_its_stage_and_never_echoes_credentials(self):
        failure = PanelHTTPError('GET', '/api/user/example', 401)
        failure.__cause__ = RuntimeError('Authorization: Bearer private-value')
        panel = SimpleNamespace(user=AsyncMock(side_effect=failure))
        self.context.args = ['example']
        with patch.object(bot, 'PANEL', panel), self.assertLogs('pg_guard', 'ERROR') as records:
            await bot.one_user(self.update, self.context)
        message = self.report.await_args.args[0]
        self.assertIsNone(self.report.await_args.kwargs.get('reply_markup'))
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
        guide = self.send.await_args.kwargs['reply_markup'].inline_keyboard
        await self.press(guide[-1][0].callback_data)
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
        call = self.report.await_args
        self.assertIn('<b>نتیجهٔ بررسی کاربران</b>', call.args[0])
        self.assertTrue(call.args[0].endswith('<a href="https://example.test">Sponsor copy</a>'))
        self.assertIsNone(call.kwargs.get('reply_markup'))
        deadline = bot._sponsor_report_until[(101, 101)]
        self.assertGreaterEqual(deadline, before + 1800)
        self.assertLessEqual(deadline, time.monotonic() + 1800)
        await bot.resources_command(self.update, self.context)
        self.assertNotIn('SPONSOR', self.message.reply_text.await_args.args[0])
        bot._sponsor_report_until[(101, 101)] = time.monotonic() - 1
        await bot.resources_command(self.update, self.context)
        self.assertIn('<b>SPONSOR</b>', self.message.reply_text.await_args.args[0])
        await self.press('check')
        self.assertNotIn('SPONSOR', self.report.await_args.args[0])

    async def test_scan_sponsor_rejection_preserves_a_plain_report_and_does_not_start_cooldown(self):
        self.sponsor_settings.return_value = ('Sponsor copy', '')
        self.monitor.panel = SimpleNamespace(users=AsyncMock(return_value=[]))
        old = self.make_message(reply_markup=bot.menu())
        permanent = self.make_message()
        self.report.side_effect = [BadRequest('Telegram rejected sponsor message'), permanent]
        await self.press('check', source=old)
        sponsored, fallback = self.report.await_args_list
        self.assertIn('SPONSOR', sponsored.args[0])
        self.assertNotIn('SPONSOR', fallback.args[0])
        self.assertTrue(all(call.kwargs.get('reply_markup') is None for call in (sponsored, fallback)))
        self.assertEqual(bot._sponsor_report_until, {})
        old.delete.assert_awaited_once()
        permanent.delete.assert_not_awaited()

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
        for call in self.message.reply_text.await_args_list + self.report.await_args_list:
            self.assertNotIn('SPONSOR', call.args[0])
        self.sponsor_settings.assert_not_awaited()
