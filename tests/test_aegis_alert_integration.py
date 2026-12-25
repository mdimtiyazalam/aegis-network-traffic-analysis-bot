"""Synthetic metadata -> real detector -> repository -> HTTP dashboard."""
import json
import sqlite3
import unittest
from contextlib import closing
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread

from aegis_alert_lab import DemoHandler, sandbox, sample
from database import alert_repository as repo, db_manager


class AlertIntegration(unittest.TestCase):
    def setUp(self):
        self.path = self.enterContext(sandbox())

    def seed(self):
        result = sample(self.path)
        saved = repo.save_detection_run(result)
        return result["alerts"][0]["alert_id"], saved

    def serve(self):
        self.http = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler))
        thread = Thread(target=self.http.serve_forever, args=(0.03,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.http.shutdown)

    def get(self, route, expected=200):
        with closing(HTTPConnection("127.0.0.1", self.http.server_port, timeout=5)) as conn:
            conn.request("GET", route)
            response = conn.getresponse()
            body = response.read()
            self.assertEqual(response.status, expected, body)
            return json.loads(body)

    def test_below_threshold(self):
        result = sample(self.path, 99)
        self.assertEqual(result["summary"]["analyzed_packets"], 99)
        self.assertEqual(result["alerts"], [])
        self.assertEqual(repo.save_detection_run(result)["created_alerts"], 0)

    def test_rule_severity_and_evidence(self):
        key, saved = self.seed()
        self.assertEqual(saved["created_alerts"], 1)
        alert = repo.get_alert(key)
        self.assertEqual(alert["host"], "192.168.195.20")
        self.assertEqual(alert["severity"], "Medium")
        self.assertEqual(alert["rule_id"], "HIGH_TCP_SYN_ACTIVITY")
        self.assertEqual(alert["status"], "New")
        self.assertEqual(alert["evidence"]["syn_packets"], 100)
        self.assertEqual(alert["evidence"]["syn_packets_per_second"], 10)
        self.assertEqual(alert["first_run_id"], saved["run_id"])

    def test_identical_replay(self):
        result = sample(self.path)
        first = repo.save_detection_run(result)
        again = repo.save_detection_run(result)
        self.assertFalse(again["run_inserted"])
        self.assertEqual(first["run_id"], again["run_id"])
        self.assertEqual(len(repo.get_recent_detection_runs()), 1)
        self.assertEqual([a["observation_count"] for a in repo.get_recent_alerts()], [1])

    def test_http_filters_and_details(self):
        key, saved = self.seed()
        self.serve()
        alerts = self.get("/api/alerts?severity=Medium&status=New")["alerts"]
        self.assertEqual([a["alert_id"] for a in alerts], [key])
        self.assertEqual(self.get("/api/alerts?severity=High")["alerts"], [])
        self.assertEqual(self.get("/api/alerts/"+key), repo.get_alert(key))
        self.assertEqual(self.get("/api/runs/"+saved["run_id"])["total_alerts"], 1)
        self.get("/api/alerts?severity=Invalid", 400)
        self.get("/api/alerts/"+"0"*64, 404)

    def test_noesis_and_overview(self):
        self.seed()
        self.serve()
        data = self.get("/api/overview")
        self.assertEqual(data["totals"]["total_packets"], 100)
        self.assertEqual(data["totals"]["total_alerts"], 1)
        self.assertEqual(data["new_high"], 0)
        self.assertEqual(data["status_counts"]["New"], 1)
        self.assertIn("supporting evidence", data["noesis"]["message"])
        self.assertEqual(data["worker"]["state"], "unknown")

    def test_status_lifecycle(self):
        key, _ = self.seed()
        self.serve()
        for status in ["Acknowledged", "Resolved"]:
            self.assertTrue(repo.update_alert_status(key, status))
            self.assertEqual(self.get("/api/alerts/"+key)["status"], status)
            self.assertEqual(self.get("/api/alerts?status=New")["alerts"], [])
            self.assertEqual(self.get("/api/overview")["status_counts"][status], 1)

    def test_isolation_and_cleanup(self):
        with sandbox() as other:
            self.assertNotEqual(self.path, other)
            self.assertEqual(repo.save_detection_run(sample(other))["created_alerts"], 1)
            with closing(sqlite3.connect(other)) as db:
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertFalse(other.exists())
        self.assertEqual(db_manager.DATABASE_PATH, self.path)
        self.assertEqual(db_manager.get_packet_count(), 0)
