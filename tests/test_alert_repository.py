import io
import sqlite3
import unittest

from contextlib import closing, redirect_stdout
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from analysis.behavior_analysis import build_host_behavior

from detection.anomaly_detection import (
    detect_behavior,
    DetectionThresholds
)

from database import db_manager

from database import alert_repository as repo

from tests.test_flow_pipeline import packet, ts


# 1. Controlled synthetic detection results

def detection_result(ports=1):

    packets = [
        packet(
            i + 1,
            i * 0.01,
            flags="S",
            destination_port=10000 + i
        )

        for i in range(ports)
    ]

    return detect_behavior(

        build_host_behavior(
            packets,
            ts(0),
            ts(10)
        ),

        DetectionThresholds(
            vertical_scan_ports=1
        )
    )


# 2. Complete repository tests

class TestAlertRepository(unittest.TestCase):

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

        # Emulate an existing packet-only database.

        original_schema = db_manager.SCHEMA_PATH.read_text(
            encoding="utf-8"
        ).split(
            "-- 3. Completed detection runs"
        )[0]

        with closing(db_manager.get_connection()) as connection:

            connection.executescript(
                original_schema
            )

        db_manager.insert_packet(
            packet(1)
        )

        with redirect_stdout(io.StringIO()):

            db_manager.initialize_database()

    def test_additive_migration(self):

        self.assertEqual(
            db_manager.get_packet_count(), 1
        )

        with redirect_stdout(io.StringIO()):

            db_manager.initialize_database()

        self.assertEqual(
            db_manager.get_packet_count(), 1
        )

        self.assertEqual(
            repo.get_recent_alerts(), []
        )

    def test_zero_alert_run(self):

        result = detection_result(0)

        saved = repo.save_detection_run(result)

        self.assertTrue(saved["run_inserted"])

        self.assertEqual(saved["created_alerts"], 0)

        run = repo.get_detection_run(
            saved["run_id"]
        )

        self.assertEqual(run["result"], result)

        self.assertEqual(
            len(repo.get_recent_detection_runs()),
            1
        )

    def test_save_and_read_alert(self):

        result = detection_result()

        saved = repo.save_detection_run(result)

        self.assertEqual(saved["created_alerts"], 1)

        alert = repo.get_alert(
            result["alerts"][0]["alert_id"]
        )

        self.assertEqual(alert["status"], "New")

        self.assertEqual(
            alert["observation_count"], 1
        )

        self.assertEqual(
            alert["evidence"],
            result["alerts"][0]["evidence"]
        )

        self.assertEqual(
            alert["first_run_id"],
            saved["run_id"]
        )

        self.assertEqual(
            db_manager.get_packet_count(), 1
        )

    def test_duplicate_run(self):

        result = detection_result()

        a = repo.save_detection_run(result)

        b = repo.save_detection_run(result)

        self.assertEqual(
            a["run_id"], b["run_id"]
        )

        self.assertFalse(b["run_inserted"])

        self.assertEqual(b["created_alerts"], 0)

        self.assertEqual(b["updated_alerts"], 0)

        self.assertEqual(
            len(repo.get_recent_detection_runs()),
            1
        )

        self.assertEqual(
            repo.get_recent_alerts()[0][
                "observation_count"
            ],
            1
        )

    def test_changed_run_preserves_triage(self):

        first = detection_result(1)

        second = detection_result(2)

        a = repo.save_detection_run(first)

        alert_id = first["alerts"][0]["alert_id"]

        self.assertEqual(
            second["alerts"][0]["alert_id"],
            alert_id
        )

        self.assertTrue(
            repo.update_alert_status(
                alert_id,
                "Acknowledged"
            )
        )

        b = repo.save_detection_run(second)

        self.assertNotEqual(
            a["run_id"], b["run_id"]
        )

        self.assertEqual(b["created_alerts"], 0)

        self.assertEqual(b["updated_alerts"], 1)

        alert = repo.get_alert(alert_id)

        self.assertEqual(
            alert["observation_count"], 2
        )

        self.assertEqual(
            alert["status"], "Acknowledged"
        )

        self.assertEqual(
            alert["first_run_id"], a["run_id"]
        )

        self.assertEqual(
            alert["last_run_id"], b["run_id"]
        )

        self.assertEqual(
            alert["evidence"]["unique_ports"], 2
        )

        self.assertEqual(
            repo.get_detection_run(
                a["run_id"]
            )["result"],
            first
        )

    def test_status_and_filters(self):

        result = detection_result()

        repo.save_detection_run(result)

        alert_id = result["alerts"][0]["alert_id"]

        self.assertTrue(
            repo.update_alert_status(
                alert_id,
                "Resolved"
            )
        )

        self.assertFalse(
            repo.update_alert_status(
                alert_id,
                "Resolved"
            )
        )

        self.assertFalse(
            repo.update_alert_status(
                "missing",
                "New"
            )
        )

        self.assertEqual(
            repo.get_recent_alerts(status="New"),
            []
        )

        self.assertEqual(
            len(
                repo.get_recent_alerts(
                    status="Resolved",
                    severity="Medium"
                )
            ),
            1
        )

        self.assertEqual(
            repo.get_recent_alerts(severity="High"),
            []
        )

    def test_summary(self):

        repo.save_detection_run(
            detection_result()
        )

        summary = repo.get_alert_summary()

        self.assertEqual(
            summary["total_alerts"], 1
        )

        self.assertEqual(
            summary["status_counts"]["New"], 1
        )

        self.assertEqual(
            summary["severity_counts"]["Medium"], 1
        )

        self.assertEqual(
            summary["severity_counts"]["High"], 0
        )

    def test_invalid_result(self):

        result = detection_result()

        for change in (
            "count",
            "identity",
            "window",
            "severity",
            "duplicate"
        ):

            bad = deepcopy(result)

            if change == "count":

                bad["summary"]["total_alerts"] += 1

            elif change == "identity":

                bad["alerts"][0]["alert_id"] = "invalid"

            elif change == "window":

                bad["alerts"][0]["window_end"] = ts(11)

            elif change == "severity":

                bad["alerts"][0]["severity"] = "invalid"

            elif change == "duplicate":

                bad["alerts"].append(
                    deepcopy(bad["alerts"][0])
                )

                bad["summary"]["total_alerts"] += 1

            with self.subTest(change=change):

                with self.assertRaises(ValueError):

                    repo.save_detection_run(bad)

        self.assertEqual(
            repo.get_recent_detection_runs(), []
        )

        self.assertEqual(
            repo.get_recent_alerts(), []
        )

    def test_invalid_filters_and_limits(self):

        for value in (0, 1001, True, "1"):

            with self.assertRaises(ValueError):

                repo.get_recent_alerts(limit=value)

            with self.assertRaises(ValueError):

                repo.get_recent_detection_runs(limit=value)

        with self.assertRaises(ValueError):

            repo.get_recent_alerts(status="invalid")

        with self.assertRaises(ValueError):

            repo.get_recent_alerts(severity="invalid")

        with self.assertRaises(ValueError):

            repo.update_alert_status(
                "missing",
                "invalid"
            )

    def test_atomic_rollback(self):

        with closing(repo.get_connection()) as connection, connection:

            connection.execute(
                """
                CREATE TRIGGER reject_alert
                BEFORE INSERT ON alerts

                BEGIN

                    SELECT RAISE(ABORT, 'test failure');

                END
                """
            )

        with self.assertRaises(sqlite3.IntegrityError):

            repo.save_detection_run(
                detection_result()
            )

        self.assertEqual(
            repo.get_recent_detection_runs(), []
        )

        self.assertEqual(
            repo.get_recent_alerts(), []
        )

    def test_foreign_keys_and_integrity(self):

        repo.save_detection_run(
            detection_result()
        )

        with closing(repo.get_connection()) as connection:

            self.assertEqual(
                connection.execute(
                    "PRAGMA foreign_keys"
                ).fetchone()[0],
                1
            )

            self.assertEqual(
                connection.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall(),
                []
            )

            self.assertEqual(
                connection.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0],
                "ok"
            )

    def test_read_only_and_missing_records(self):

        result = detection_result()

        before = deepcopy(result)

        repo.save_detection_run(result)

        self.assertEqual(result, before)

        self.assertIsNone(
            repo.get_alert("missing")
        )

        self.assertIsNone(
            repo.get_detection_run("missing")
        )

        self.assertEqual(
            db_manager.get_packet_count(), 1
        )


if __name__ == "__main__":

    unittest.main()