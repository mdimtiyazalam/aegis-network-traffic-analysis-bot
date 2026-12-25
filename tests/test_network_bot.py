import io
import unittest

from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent import network_bot as bot

from database import db_manager, alert_repository

from config import settings

from tests.test_flow_pipeline import (
    packet,
    sample_packets,
    ts
)


def completed_capture(count=1):

    return {
        "packets_stored": count,

        "storage_failures": 0,

        "stop_reason": "Packet limit reached"
    }


class TestNetworkBot(unittest.TestCase):

    def setUp(self):

        directory = TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)

        db_patch = patch.multiple(

            db_manager,

            DATABASE_DIRECTORY=self.root,

            DATABASE_PATH=self.root / "test.db"
        )

        db_patch.start()

        self.addCleanup(db_patch.stop)

        config_patch = patch.multiple(

            settings,

            PROJECT_ROOT=self.root,

            ENABLE_DATABASE_STORAGE=True,

            CAPTURE_TIMEOUT=30,

            CAPTURE_PACKET_COUNT=20
        )

        config_patch.start()

        self.addCleanup(config_patch.stop)

        with redirect_stdout(io.StringIO()):

            db_manager.initialize_database()

    def insert_sample(self):

        for p in sample_packets():

            db_manager.insert_packet(p)

    def test_historical_analysis(self):

        self.insert_sample()

        with patch.object(
            bot,
            "capture_batch"
        ) as capture:

            result = bot.run_analysis_cycle(
                ts(0), ts(40)
            )

        capture.assert_not_called()

        self.assertEqual(
            result["mode"], "analysis_only"
        )

        self.assertEqual(result["total_packets"], 7)

        self.assertEqual(result["analyzed_packets"], 6)

        self.assertEqual(
            result["storage"]["detected_alerts"], 0
        )

        self.assertEqual(
            len(alert_repository.get_recent_detection_runs()),
            1
        )

        self.assertEqual(
            db_manager.get_packet_count(), 7
        )

    def test_historical_repeat(self):

        self.insert_sample()

        a = bot.run_analysis_cycle(
            ts(0), ts(40)
        )

        b = bot.run_analysis_cycle(
            ts(0), ts(40)
        )

        self.assertTrue(
            a["storage"]["run_inserted"]
        )

        self.assertFalse(
            b["storage"]["run_inserted"]
        )

    def test_live_capture_integration(self):

        def capture():

            db_manager.insert_packet(
                packet(1, 1)
            )

            return completed_capture()

        with patch.object(
            bot,
            "capture_batch",
            side_effect=capture
        ):

            with patch.object(
                bot,
                "utc_now",
                side_effect=[
                    datetime.fromisoformat(ts(0)),
                    datetime.fromisoformat(ts(2))
                ]
            ):

                result = bot.run_capture_cycle()

        self.assertEqual(result["mode"], "live")

        self.assertEqual(result["total_packets"], 1)

        self.assertEqual(
            result["capture"]["packets_stored"], 1
        )

        self.assertTrue(
            result["storage"]["run_inserted"]
        )

    def test_capture_count_mismatch(self):

        with patch.object(
            bot,
            "capture_batch",
            return_value=completed_capture(1)
        ):

            with patch.object(
                bot,
                "utc_now",
                side_effect=[
                    datetime.fromisoformat(ts(0)),
                    datetime.fromisoformat(ts(2))
                ]
            ):

                with self.assertRaises(RuntimeError):

                    bot.run_capture_cycle()

        self.assertEqual(
            alert_repository.get_recent_detection_runs(),
            []
        )

    def test_interrupted_capture(self):

        with patch.object(
            bot,
            "capture_batch",
            return_value={
                "stop_reason": "Stopped by user"
            }
        ):

            with self.assertRaises(KeyboardInterrupt):

                bot.run_capture_cycle()

        self.assertEqual(
            alert_repository.get_recent_detection_runs(),
            []
        )

    def test_failed_capture(self):

        with patch.object(
            bot,
            "capture_batch",
            side_effect=RuntimeError("failure")
        ):

            with self.assertRaises(RuntimeError):

                bot.run_capture_cycle()

        self.assertEqual(
            alert_repository.get_recent_detection_runs(),
            []
        )

    def test_disabled_storage_and_unbounded_capture(self):

        with patch.object(
            settings,
            "ENABLE_DATABASE_STORAGE",
            False
        ):

            with self.assertRaises(ValueError):

                bot.run_capture_cycle()

        with patch.object(
            settings,
            "CAPTURE_TIMEOUT",
            0
        ):

            with self.assertRaises(ValueError):

                bot.run_capture_cycle()

    def test_finite_schedule(self):

        with patch.object(
            bot,
            "run_capture_cycle"
        ) as cycle:

            with patch.object(
                bot.time,
                "sleep"
            ) as sleep:

                self.assertEqual(
                    bot.run_live(
                        cycles=3,
                        interval=2
                    ),
                    3
                )

        self.assertEqual(cycle.call_count, 3)

        self.assertEqual(sleep.call_count, 2)

    def test_invalid_schedule(self):

        for cycles, interval in (

            (0, 1),

            (True, 1),

            (1001, 1),

            (1, 0),

            (1, float("nan")),

            (1, True)
        ):

            with self.subTest(
                cycles=cycles,
                interval=interval
            ):

                with self.assertRaises(ValueError):

                    bot.validate_schedule(
                        cycles,
                        interval
                    )

    def test_finite_failure(self):

        with patch.object(
            bot,
            "run_capture_cycle",
            side_effect=RuntimeError("failure")
        ):

            with patch.object(
                bot.LOGGER,
                "exception"
            ):

                with patch.object(
                    bot.time,
                    "sleep"
                ) as sleep:

                    with self.assertRaises(RuntimeError):

                        bot.run_live(cycles=2)

        sleep.assert_not_called()

    def test_continuous_retry_and_recovery(self):

        with patch.object(
            bot,
            "run_capture_cycle",
            side_effect=[
                RuntimeError("failure"),
                {},
                KeyboardInterrupt
            ]
        ) as cycle:

            with patch.object(
                bot.LOGGER,
                "exception"
            ):

                with patch.object(
                    bot.time,
                    "sleep"
                ) as sleep:

                    with self.assertRaises(KeyboardInterrupt):

                        bot.run_live(cycles=None)

        self.assertEqual(cycle.call_count, 3)

        self.assertEqual(sleep.call_count, 2)

    def test_continuous_failure_limit(self):

        with patch.object(
            bot,
            "run_capture_cycle",
            side_effect=RuntimeError("failure")
        ) as cycle:

            with patch.object(
                bot.LOGGER,
                "exception"
            ):

                with patch.object(
                    bot.time,
                    "sleep"
                ) as sleep:

                    with self.assertRaises(RuntimeError):

                        bot.run_live(cycles=None)

        self.assertEqual(cycle.call_count, 3)

        self.assertEqual(sleep.call_count, 2)

    def test_cli_historical_logging(self):

        self.insert_sample()

        with redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()):

            code = bot.main([
                "--analyze-only",

                "--start-time",
                ts(0),

                "--end-time",
                ts(40)
            ])

        self.assertEqual(code, 0)

        log = (
            self.root
            / "logs"
            / "network_bot.log"
        ).read_text()

        self.assertIn(
            "Cycle completed",
            log
        )

        self.assertEqual(
            len(alert_repository.get_recent_detection_runs()),
            1
        )

    def test_cli_interruption_and_invalid_arguments(self):

        with patch.object(
            bot,
            "run_live",
            side_effect=KeyboardInterrupt
        ):

            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):

                self.assertEqual(
                    bot.main([]),
                    130
                )

        with redirect_stderr(io.StringIO()):

            with self.assertRaises(SystemExit) as cm:

                bot.main([
                    "--start-time",
                    ts(0)
                ])

        self.assertEqual(
            cm.exception.code,
            2
        )


if __name__ == "__main__":

    unittest.main()