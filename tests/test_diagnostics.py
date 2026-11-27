import errno
import logging
import socket
import sqlite3
import ssl
import unittest

import httpx

from diagnostics import LibraryLogFilter, PanelError, PanelHTTPError, PanelResponseError, diagnose, record_failure


class DiagnosticTests(unittest.TestCase):
    def test_http_statuses_are_not_guessed(self):
        for status, kind in ((401, 'auth'), (403, 'forbidden'), (404, 'not_found'),
                             (429, 'rate_limit'), (503, 'server'), (418, 'http')):
            with self.subTest(status=status):
                failure = diagnose(PanelHTTPError('GET', '/api/users', status), 'فهرست کاربران')
                self.assertEqual((failure.kind, failure.code, failure.stage), (kind, status, 'فهرست کاربران'))
                self.assertTrue(failure.advice)
                self.assertEqual(failure.detail, '')

    def test_only_reported_permission_and_safe_api_detail_are_kept(self):
        response = httpx.Response(403, json={'detail': {'missing_permission': 'nodes.stats',
                                                      'api_key': 'secret-value'}})
        failure = diagnose(PanelHTTPError('GET', '/nodes', 403, response), 'نود')
        self.assertIn('nodes.stats', failure.detail)
        self.assertNotIn('secret-value', str(failure))
        response = httpx.Response(429, headers={'Retry-After': '15'})
        failure = diagnose(PanelHTTPError('GET', '/nodes', 429, response), 'نود')
        self.assertIn('15', failure.detail)
        response = httpx.Response(503, json={'detail': {'code': 'node_connection_failed'}})
        failure = diagnose(PanelHTTPError('GET', '/nodes', 503, response), 'نود')
        self.assertEqual(failure.kind, 'node')
        self.assertEqual(failure.code, 503)

    def test_transport_causes_are_classified_through_exception_chain(self):
        for cause, kind in (
            (socket.gaierror(socket.EAI_NONAME, 'secret hostname'), 'dns'),
            (ConnectionRefusedError(errno.ECONNREFUSED, 'secret address'), 'refused'),
            (ssl.SSLCertVerificationError(1, 'secret endpoint'), 'tls_certificate'),
            (httpx.ConnectTimeout('secret endpoint'), 'timeout'),
            (httpx.ConnectError('arbitrary transport message'), 'network'),
        ):
            with self.subTest(kind=kind):
                wrapped = PanelError()
                wrapped.__cause__ = cause
                failure = diagnose(wrapped, 'شبکه')
                self.assertEqual(failure.kind, kind)
                self.assertNotIn('secret', repr(failure))

    def test_invalid_data_database_and_unknown_errors_are_distinct(self):
        failure = diagnose(PanelResponseError('invalid_json'), 'خواندن پنل')
        self.assertEqual(failure.kind, 'invalid_response')
        self.assertIn('JSON', failure.reason)
        failure = diagnose(sqlite3.OperationalError('database is locked'), 'ثبت داده')
        self.assertEqual(failure.kind, 'database')
        self.assertIsNone(failure.code)  # This synthetic exception never carried a SQLite code.
        self.assertEqual(diagnose(RuntimeError('could contain credentials'), 'پردازش').kind, 'unknown')

    def test_logs_keep_frames_and_cause_types_without_exception_values(self):
        def attempt():
            try:
                raise httpx.ConnectError('Authorization: Bearer token-value password=hunter')
            except httpx.ConnectError as exc:
                raise PanelError('https://account:credential@example.test') from exc

        with self.assertLogs('test.diagnostics', 'ERROR') as records:
            try:
                attempt()
            except PanelError as exc:
                failure = record_failure(logging.getLogger('test.diagnostics'), exc, 'درخواست پنل')
        reported = repr(failure) + '\n'.join(records.output)
        for secret in ('token-value', 'Authorization:', 'hunter', 'credential', 'example.test'):
            self.assertNotIn(secret, reported)
        for evidence in ('in attempt', 'ConnectError', 'PanelError'):
            self.assertIn(evidence, reported)

    def test_library_logging_removes_raw_payloads_and_exception_text(self):
        try:
            raise httpx.ConnectError('Authorization: Bearer private-value')
        except httpx.ConnectError as exc:
            record = logging.LogRecord('telegram.ext.Updater', logging.ERROR, __file__, 1,
                                       'request URL: %s', ('https://private-url',),
                                       (type(exc), exc, exc.__traceback__))
        self.assertTrue(LibraryLogFilter().filter(record))
        rendered = logging.Formatter().format(record)
        self.assertIn('ConnectError', rendered)
        self.assertIn('in test_library_logging', rendered)
        self.assertNotIn('private-value', rendered)
        self.assertNotIn('private-url', rendered)
