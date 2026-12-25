"""Read-only investigation snapshot tests using the Step 11 temporary database."""
import unittest
from contextlib import closing

from aegis_alert_lab import sandbox, sample
from database import alert_repository as repo, db_manager
from dashboard import server


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.path = self.enterContext(sandbox())

    def seed(self):
        result = sample(self.path)
        repo.save_detection_run(result)
        return result["alerts"][0]["alert_id"]

    def focus(self):
        return server.get_overview()["priority_alert"]

    def test_empty(self):
        self.assertIsNone(self.focus())

    def test_evidence(self):
        key = self.seed()
        before = self.path.read_bytes()
        alert = self.focus()
        self.assertEqual(alert["alert_id"], key)
        self.assertEqual(alert["severity"], "Medium")
        self.assertEqual(alert["evidence"]["syn_packets"], 100)
        self.assertEqual(alert["evidence"]["syn_packets_per_second"], 10)
        self.assertEqual(self.path.read_bytes(), before)

    def test_status(self):
        key = self.seed()
        for status in ("Acknowledged", "Resolved"):
            repo.update_alert_status(key, status)
            self.assertIsNone(self.focus())

    def test_priority_and_filters(self):
        key = self.seed()
        with closing(db_manager.get_connection()) as db, db:
            db.execute("CREATE TEMP TABLE extra AS SELECT * FROM alerts")
            db.execute("UPDATE extra SET alert_id='other', severity='High', last_recorded_at='2000-01-01T00:00:00+00:00'")
            db.execute("INSERT INTO alerts SELECT * FROM extra")
        self.assertEqual(server.get_alerts(severity="Medium")[0]["alert_id"], key)
        self.assertEqual(self.focus()["alert_id"], "other")
        with closing(db_manager.get_connection()) as db, db:
            db.execute("UPDATE alerts SET severity='Medium' WHERE alert_id='other'")
        self.assertEqual(self.focus()["alert_id"], key)

    def test_malformed_evidence(self):
        self.seed()
        with closing(db_manager.get_connection()) as db, db:
            db.execute("UPDATE alerts SET evidence_json='bad'")
        self.assertEqual(self.focus()["evidence"], {})
