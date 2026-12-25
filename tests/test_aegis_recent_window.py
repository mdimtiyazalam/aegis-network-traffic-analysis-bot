"""Offline checks. Each test owns a disposable SQLite database."""
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from analysis.recent_window import review
from config import settings
from detection.anomaly_detection import DetectionThresholds


class RecentWindowTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "example.db"
        self.end = datetime(2026, 12, 24, 10, tzinfo=timezone.utc)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""CREATE TABLE packets(id INTEGER PRIMARY KEY, timestamp TEXT,
                source_ip TEXT, destination_ip TEXT, protocol TEXT, source_port INTEGER,
                destination_port INTEGER, packet_size INTEGER, tcp_flags TEXT,
                icmp_type INTEGER, icmp_code INTEGER)""")

    def add(self, ages):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executemany("""INSERT INTO packets VALUES(NULL,?,
                '192.168.195.20','192.168.195.130','TCP',52000,443,60,'S',NULL,NULL)""",
                [((self.end-timedelta(seconds=a)).isoformat(),) for a in ages])

    def test_cap_allows_minimum_counts(self):
        t = DetectionThresholds()
        self.assertGreaterEqual(settings.CAPTURE_PACKET_COUNT,
                                max(t.syn_min_packets, t.traffic_min_packets))

    def test_quiet(self):
        result = review(self.path, self.end)
        self.assertEqual(result["stored_packets"], 0)
        self.assertEqual(result["alerts"], [])

    def test_start_inclusive_end_exclusive(self):
        self.add([61, 60, 1, 0])
        self.assertEqual(review(self.path, self.end)["stored_packets"], 2)

    def test_two_batches_and_no_writes(self):
        self.add([8]*50)
        self.add([2]*50)
        old = self.path.read_bytes()
        result = review(self.path, self.end, seconds=10)
        self.assertEqual(result["summary"]["analyzed_packets"], 100)
        self.assertEqual(result["summary"]["rule_counts"]["HIGH_TCP_SYN_ACTIVITY"], 1)
        self.assertEqual(self.path.read_bytes(), old)

    def test_longer_window_changes_rate(self):
        self.add([5]*100)
        result = review(self.path, self.end, seconds=60)
        self.assertNotIn("HIGH_TCP_SYN_ACTIVITY", result["summary"]["rule_counts"])

    def test_no_partial_results(self):
        self.add([2, 3])
        with self.assertRaisesRegex(ValueError, "Too many"):
            review(self.path, self.end, limit=1)

    def test_invalid_duration(self):
        for seconds in (0, -1, 301, True):
            with self.assertRaises(ValueError):
                review(self.path, self.end, seconds=seconds)
