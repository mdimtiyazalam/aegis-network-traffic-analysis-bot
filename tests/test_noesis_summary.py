import unittest
from datetime import datetime, timezone, timedelta
from analysis.noesis_summary import summarize


class TestNoesisSummary(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 24, 6, 28, 46, tzinfo=timezone.utc)
        self.old = "2026-12-22T12:52:19Z"
        stamp = self.now.isoformat()
        self.run = dict(recorded_at=stamp, window_end=stamp, analyzed_packets=16)
        self.data = dict(totals=dict(last_packet_at=stamp, total_packets=34),
                         latest_run=self.run, status_counts={"New": 0}, new_high=0,
                         protocol_distribution=[dict(protocol="ICMP", packet_count=26)])

    def result(self):
        return summarize(self.data, self.now)

    def test_recent(self):
        self.assertEqual(self.result()["state"], "recent")
        self.assertIn("76.5%", self.result()["message"])

    def test_refresh_does_not_reset_capture_age(self):
        self.data["generated_at"] = self.now.isoformat()
        self.data["totals"]["last_packet_at"] = self.old
        self.assertEqual(self.result()["state"], "stale")
        self.assertIn("41 h 36 min", self.result()["message"])

    def test_old_window(self):
        self.run["window_end"] = self.old
        self.assertEqual(self.result()["state"], "stale")

    def test_old_run(self):
        self.run["recorded_at"] = self.old
        self.assertEqual(self.result()["state"], "stale")

    def test_no_run(self):
        self.data["latest_run"] = None
        self.assertEqual(self.result()["state"], "unknown")

    def test_no_packets(self):
        self.data["totals"] = dict(total_packets=0, last_packet_at=None)
        self.assertEqual(self.result()["state"], "unknown")

    def test_boundary(self):
        self.run["recorded_at"] = (self.now - timedelta(minutes=15)).isoformat()
        self.assertEqual(self.result()["state"], "stale")

    def test_bad_time(self):
        for value in ["invalid", "2050-01-01T00:00:00Z", None]:
            self.run["window_end"] = value
            self.assertEqual(self.result()["state"], "unknown")

    def test_empty_run(self):
        self.run["analyzed_packets"] = 0
        self.assertEqual(self.result()["state"], "empty")

    def test_alert_priority_survives_stale_data(self):
        self.run["window_end"] = self.old
        self.data.update(new_high=1, status_counts={"New": 1})
        self.assertIn("high-severity", self.result()["message"])

    def test_newer_packets(self):
        self.run["window_end"] = (self.now - timedelta(seconds=15)).isoformat()
        self.assertIn("Newer packets", self.result()["message"])
