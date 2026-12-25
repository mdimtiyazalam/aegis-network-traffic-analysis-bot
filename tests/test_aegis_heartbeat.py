import tempfile
import unittest
from pathlib import Path
from agent.heartbeat import Heartbeat, health


class TestHeartbeat(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "health.json"

    def test_missing(self):
        self.assertEqual(health(self.path)["state"], "unknown")
        self.assertFalse(self.path.exists())

    def test_invalid(self):
        self.path.write_text("{")
        self.assertEqual(health(self.path)["state"], "unknown")

    def test_quiet(self):
        with Heartbeat(self.path) as worker:
            worker.last_packets = 0
            worker.completed = 2
            worker.phase("waiting", 20)
            data = health(self.path)
            self.assertEqual(data["state"], "running")
            self.assertEqual(data["last_packets"], 0)
            self.assertEqual(data["completed"], 2)

    def test_deadline(self):
        with Heartbeat(self.path) as worker:
            self.assertEqual(health(self.path,worker.started+100)["state"], "unresponsive")

    def test_lock_lost(self):
        with Heartbeat(self.path):
            old = self.path.read_text()
        self.path.write_text(old)
        self.assertEqual(health(self.path)["state"], "unresponsive")

    def test_duplicate(self):
        with Heartbeat(self.path):
            with self.assertRaises(BlockingIOError):
                with Heartbeat(self.path):
                    pass
            self.assertEqual(health(self.path)["state"], "running")

    def test_recovery(self):
        with Heartbeat(self.path) as worker:
            worker.failures = 1
            worker.phase("retrying", 20)
            self.assertEqual(health(self.path)["state"], "degraded")
            worker.failures = 0
            worker.phase("waiting", 20)
            self.assertEqual(health(self.path)["state"], "running")

    def test_interrupt(self):
        with self.assertRaises(KeyboardInterrupt):
            with Heartbeat(self.path):
                raise KeyboardInterrupt
        self.assertEqual(health(self.path)["state"], "stopped")

    def test_failure(self):
        with self.assertRaises(RuntimeError):
            with Heartbeat(self.path):
                raise RuntimeError
        self.assertEqual(health(self.path)["state"], "failed")
