import http.client
import io
import json
import sqlite3
import threading
import unittest

from contextlib import closing, redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from analysis.behavior_analysis import build_host_behavior

from detection.anomaly_detection import (
    detect_behavior,
    DetectionThresholds
)

from database import db_manager, alert_repository

from dashboard import server

from tests.test_flow_pipeline import (
    packet,
    sample_packets,
    ts
)


class TestDashboard(unittest.TestCase):

    def setUp(self):

        directory = TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        patcher = patch.multiple(
            db_manager,

            DATABASE_DIRECTORY=Path(directory.name),

            DATABASE_PATH=Path(directory.name) / "test.db"
        )

        patcher.start()

        self.addCleanup(patcher.stop)

        with redirect_stdout(io.StringIO()):

            db_manager.initialize_database()

    def populate(self):

        for p in sample_packets():

            db_manager.insert_packet(p)

        result = detect_behavior(

            build_host_behavior(
                sample_packets(),
                ts(0),
                ts(40)
            ),

            DetectionThresholds(
                vertical_scan_ports=1
            )
        )

        saved = alert_repository.save_detection_run(
            result
        )

        return (
            saved["run_id"],
            result["alerts"][0]["alert_id"]
        )

    def test_empty_overview(self):

        overview = server.get_overview()

        self.assertEqual(
            overview["totals"]["total_packets"], 0
        )

        self.assertEqual(
            overview["totals"]["total_alerts"], 0
        )

        self.assertIsNone(
            overview["latest_run"]
        )

    def test_overview_accounting(self):

        self.populate()

        overview = server.get_overview()

        self.assertEqual(
            overview["totals"]["total_packets"], 7
        )

        self.assertEqual(
            overview["totals"]["total_runs"], 1
        )

        self.assertEqual(
            overview["totals"]["total_alerts"], 1
        )

        self.assertEqual(
            overview["latest_run"]["summary"]["analyzed_packets"],
            6
        )

        self.assertEqual(
            sum(
                p["packet_count"]
                for p in overview["protocol_distribution"]
            ),
            7
        )

    def test_filter_and_detail(self):

        run_id, alert_id = self.populate()

        alerts = server.get_alerts(
            status="New",
            severity="Medium"
        )

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["alert_id"],
            alert_id
        )

        self.assertEqual(
            server.get_alerts(severity="High"),
            []
        )

        self.assertEqual(
            server.get_record("alerts", alert_id),
            alerts[0]
        )

        self.assertEqual(
            server.get_record(
                "runs", run_id
            )["result"]["summary"]["total_alerts"],
            1
        )

        self.assertIsNone(
            server.get_record(
                "alerts", "0" * 64
            )
        )

    def test_read_only_connection(self):

        self.populate()

        with closing(server.read_connection()) as connection:

            with self.assertRaises(sqlite3.OperationalError):

                connection.execute("DELETE FROM packets")

        self.assertEqual(
            db_manager.get_packet_count(), 7
        )

    def test_missing_database_not_created(self):

        missing = (
            Path(db_manager.DATABASE_DIRECTORY)
            / "missing.db"
        )

        with patch.object(
            db_manager,
            "DATABASE_PATH",
            missing
        ):

            with self.assertRaises(sqlite3.OperationalError):

                server.get_overview()

        self.assertFalse(missing.exists())

    def test_invalid_filters(self):

        for options in (
            {"limit": 0},
            {"limit": True},
            {"limit": 101},
            {"status": "bad"},
            {"severity": "bad"}
        ):

            with self.subTest(options=options):

                with self.assertRaises(ValueError):

                    server.get_alerts(**options)

        with self.assertRaises(ValueError):

            server.get_record(
                "alerts", "not-an-id"
            )

    def test_http_routes_and_security(self):

        run_id, alert_id = self.populate()

        with patch.object(
            server.DashboardHandler,
            "log_message"
        ):

            with ThreadingHTTPServer(
                ("127.0.0.1", 0),
                server.DashboardHandler
            ) as httpd:

                thread = threading.Thread(
                    target=httpd.serve_forever,
                    daemon=True
                )

                thread.start()

                def request(
                    path,
                    method="GET",
                    headers=None
                ):

                    connection = http.client.HTTPConnection(
                        "127.0.0.1",
                        httpd.server_port,
                        timeout=5
                    )

                    try:

                        connection.request(
                            method,
                            path,
                            headers=headers or {}
                        )

                        response = connection.getresponse()

                        return (
                            response.status,
                            response.getheaders(),
                            response.read()
                        )

                    finally:

                        connection.close()

                try:

                    status, headers, body = request("/")

                    self.assertEqual(status, 200)

                    self.assertIn(
                        b"Network Monitor", body
                    )

                    self.assertIn(
                        "Content-Security-Policy",
                        dict(headers)
                    )

                    for path in (
                        "/static/dashboard.css",
                        "/static/dashboard.js",
                        "/api/overview",
                        "/api/alerts?severity=Medium",
                        "/api/alerts/" + alert_id,
                        "/api/runs/" + run_id
                    ):

                        with self.subTest(path=path):

                            self.assertEqual(
                                request(path)[0], 200
                            )

                    self.assertEqual(
                        request("/api/alerts?limit=0")[0],
                        400
                    )

                    self.assertEqual(
                        request(
                            "/api/alerts?status=New&status=Resolved"
                        )[0],
                        400
                    )

                    self.assertEqual(
                        request("/api/alerts/" + "0" * 64)[0],
                        404
                    )

                    self.assertEqual(
                        request("/static/../../config/settings.py")[0],
                        404
                    )

                    self.assertEqual(
                        request("/api/overview", "POST")[0],
                        405
                    )

                    self.assertEqual(
                        request(
                            "/api/overview",
                            headers={"Host": "example.com"}
                        )[0],
                        403
                    )

                    self.assertEqual(
                        json.loads(
                            request("/api/overview")[2]
                        )["totals"]["total_packets"],
                        7
                    )

                finally:

                    httpd.shutdown()

                    thread.join(timeout=5)

        self.assertEqual(
            db_manager.get_packet_count(), 7
        )


if __name__ == "__main__":

    unittest.main()