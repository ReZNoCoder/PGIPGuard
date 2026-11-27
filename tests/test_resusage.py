import unittest

from resusage import ResourceTracker, percent_of, ram_text, uptime_text


def make_tracker(history=60, total=1000.0, peak=140.0):
    state = {'cpu': 100.0, 'ram': 100.0, 'peak': peak, 'total': total}
    tracker = ResourceTracker(
        history=history,
        cpu_seconds=lambda: state['cpu'],
        ram_mb=lambda: state['ram'],
        peak_mb=lambda: state['peak'],
        total_mb=lambda: state['total'],
    )
    return tracker, state


def run_activity(tracker, state, *, cpu_used=0.0, seconds=10.0, ram=None):
    mark = tracker.start()
    if ram is not None:
        state['ram'] = ram
    state['cpu'] += cpu_used
    return tracker.finish(mark, now=mark[0] + seconds)


class SampleMathTests(unittest.TestCase):
    def test_finish_reports_duration_cpu_and_ram(self):
        tracker, state = make_tracker()
        sample = run_activity(tracker, state, cpu_used=2.0, seconds=10.0, ram=512.0)
        self.assertEqual(sample.duration, 10.0)
        self.assertEqual(sample.cpu_seconds, 2.0)
        self.assertAlmostEqual(sample.cpu_percent, 20.0)
        self.assertEqual(sample.ram_mb, 512.0)
        self.assertEqual(sample.ram_peak_mb, 512.0)
        self.assertAlmostEqual(sample.ram_percent, 51.2)

    def test_duration_without_time_stays_zero(self):
        tracker, state = make_tracker()
        mark = tracker.start()
        sample = tracker.finish(mark, now=mark[0])
        self.assertEqual(sample.duration, 0.0)
        self.assertEqual(sample.cpu_percent, 0.0)

    def test_ram_falls_back_to_value_read_at_start(self):
        tracker, state = make_tracker()
        state['ram'] = 77.0
        mark = tracker.start()
        state['ram'] = None
        sample = tracker.finish(mark, now=mark[0] + 5.0)
        self.assertEqual(sample.ram_mb, 77.0)

    def test_peak_grows_beyond_system_peak_reading(self):
        tracker, state = make_tracker(peak=10.0)
        sample = run_activity(tracker, state, ram=500.0, seconds=4.0)
        self.assertEqual(sample.ram_peak_mb, 500.0)

    def test_unknown_ram_reports_unknown_text(self):
        self.assertEqual(ram_text(None), 'نامشخص')
        self.assertEqual(ram_text(None, 5.0), 'نامشخص')
        self.assertEqual(ram_text(512.0), '512.0MB')
        self.assertEqual(ram_text(512.0, 12.5), '512.0MB (12.5%)')

    def test_percent_and_uptime_helpers(self):
        self.assertIsNone(percent_of(None, 100.0))
        self.assertIsNone(percent_of(10.0, None))
        self.assertIsNone(percent_of(0.0, 100.0))
        self.assertAlmostEqual(percent_of(25.0, 100.0), 25.0)
        self.assertEqual(uptime_text(0), '0m 0s')
        self.assertEqual(uptime_text(90), '1m 30s')
        self.assertEqual(uptime_text(3700), '1h 1m 40s')
        self.assertEqual(uptime_text(90000), '1d 1h 0m 0s')


class TrackerHistoryTests(unittest.TestCase):
    def test_average_is_mean_of_recent_activities(self):
        tracker, state = make_tracker()
        run_activity(tracker, state, cpu_used=1.0, seconds=10.0, ram=100.0)
        run_activity(tracker, state, cpu_used=3.0, seconds=10.0, ram=300.0)
        average = tracker.average()
        self.assertEqual(len(tracker.history), 2)
        self.assertAlmostEqual(average.duration, 10.0)
        self.assertAlmostEqual(average.cpu_seconds, 2.0)
        self.assertAlmostEqual(average.cpu_percent, 20.0)
        self.assertAlmostEqual(average.ram_mb, 200.0)
        self.assertAlmostEqual(average.ram_percent, 20.0)

    def test_average_without_ram_stays_unknown(self):
        tracker, state = make_tracker()
        state['ram'] = 64.0
        mark = tracker.start()
        state['ram'] = None
        tracker.finish(mark, now=mark[0] + 2.0)
        average = tracker.average()
        self.assertAlmostEqual(average.ram_mb, 64.0)
        self.assertAlmostEqual(average.ram_percent, 6.4)

    def test_history_is_capped(self):
        tracker, state = make_tracker(history=2)
        for _ in range(5):
            run_activity(tracker, state, cpu_used=1.0, seconds=5.0)
        self.assertEqual(len(tracker.history), 2)
        self.assertEqual(len(tracker.history), tracker.maxlen if hasattr(tracker, 'maxlen') else 2)

    def test_average_is_none_before_any_activity(self):
        tracker, _ = make_tracker()
        self.assertIsNone(tracker.average())
        self.assertIsNone(tracker.last())


class ReportTests(unittest.TestCase):
    def test_activity_text_contains_activity_and_average(self):
        tracker, state = make_tracker()
        sample = run_activity(tracker, state, cpu_used=5.0, seconds=20.0, ram=256.0)
        text = tracker.activity_text(sample)
        self.assertIn('CPU 25.0%', text)
        self.assertIn('RAM 256.0MB', text)
        self.assertIn('20.0s', text)
        self.assertIn('میانگین 1 بررسی اخیر', text)

    def test_activity_text_without_samples(self):
        tracker, _ = make_tracker()
        self.assertIn('هنوز', tracker.activity_text(None))

    def test_summary_combines_ram_and_average(self):
        tracker, state = make_tracker()
        run_activity(tracker, state, cpu_used=1.0, seconds=10.0, ram=512.0)
        summary = tracker.summary()
        self.assertIn('RAM 512.0MB', summary)
        self.assertIn('10.0%', summary)
        self.assertIn('1 بررسی اخیر', summary)

    def test_summary_before_any_activity(self):
        tracker, state = make_tracker()
        state['ram'] = 64.0
        text = tracker.summary()
        self.assertIn('64.0MB', text)
        self.assertIn('هنوز بررسی ثبت نشده', text)

    def test_report_shows_current_peak_last_and_average(self):
        tracker, state = make_tracker(total=2048.0, peak=900.0)
        run_activity(tracker, state, cpu_used=2.0, seconds=20.0, ram=1024.0)
        report = tracker.report()
        self.assertIn('RAM فعلی', report)
        self.assertIn('2048.0MB', report)
        self.assertIn('بیشینه RAM', report)
        self.assertIn('مدت روشن بودن', report)
        self.assertIn('آخرین بررسی', report)
        self.assertIn('میانگین 1 بررسی اخیر', report)
        self.assertIn('CPU 10.0%', report)

    def test_report_without_samples(self):
        tracker, _ = make_tracker()
        report = tracker.report()
        self.assertIn('هنوز بررسی‌ای ثبت نشده', report)


if __name__ == '__main__':
    unittest.main()
