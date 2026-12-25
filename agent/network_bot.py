"""Autonomous, bounded network capture and detection workflow."""

import argparse
import json
import logging
import math
import signal
import sys
import time

from datetime import datetime, timezone

from logging.handlers import RotatingFileHandler

from analysis.behavior_analysis import get_behavior_analysis

from detection.anomaly_detection import detect_behavior

from database import db_manager, alert_repository

from config import settings
from agent.heartbeat import Heartbeat


_worker = None


LOGGER = logging.getLogger("network_traffic_bot")

DEFAULT_INTERVAL = 5.0

MAX_CONSECUTIVE_FAILURES = 3


# 1. Operational logging

def configure_logging():

    path = (
        settings.PROJECT_ROOT
        / "logs"
        / "network_bot.log"
    )

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    formatter = logging.Formatter(
        "%(asctime)sZ [%(levelname)s] %(message)s",

        datefmt="%Y-%m-%dT%H:%M:%S"
    )

    formatter.converter = time.gmtime

    handlers = [

        RotatingFileHandler(
            path,

            maxBytes=1_000_000,

            backupCount=3,

            encoding="utf-8"
        ),

        logging.StreamHandler()
    ]

    LOGGER.setLevel(logging.INFO)

    LOGGER.propagate = False

    for handler in handlers:

        handler.setFormatter(formatter)

        LOGGER.addHandler(handler)

    return handlers


def close_logging(handlers):

    for handler in handlers:

        LOGGER.removeHandler(handler)

        handler.close()


def utc_now():

    return datetime.now(timezone.utc)


# 2. Capture configuration and batch integration

def validate_live_settings():

    if not settings.ENABLE_DATABASE_STORAGE:

        raise ValueError(
            "Live bot requires packet database storage."
        )

    if (
        type(settings.CAPTURE_TIMEOUT) not in (int, float)

        or not math.isfinite(settings.CAPTURE_TIMEOUT)

        or settings.CAPTURE_TIMEOUT <= 0
    ):

        raise ValueError(
            "Live bot requires a positive capture timeout."
        )

    if (
        type(settings.CAPTURE_PACKET_COUNT) is not int

        or settings.CAPTURE_PACKET_COUNT < 0
    ):

        raise ValueError(
            "Invalid capture packet limit."
        )


def capture_batch():

    # Historical analysis does not require Scapy.

    from capture.packet_capture import start_capture

    return start_capture()


# 3. Analyze and persist one time window

def run_analysis_cycle(
    start_time=None,
    end_time=None,
    capture=None
):

    behavior = get_behavior_analysis(
        start_time,
        end_time
    )

    # Verify that a live capture matches retrieved packets.

    if capture is not None:

        if capture["packets_stored"] != behavior["total_packets"]:

            raise RuntimeError(
                "Capture count differs from window retrieval count; "
                "packets remain stored for historical analysis."
            )

    # Automatically evaluate detection rules.

    detection = detect_behavior(
        behavior
    )

    # Store completed analysis and alerts.

    storage = alert_repository.save_detection_run(
        detection
    )

    result = {

        "mode": (
            "live"
            if capture is not None
            else "analysis_only"
        ),

        "window_start": behavior["window_start"],

        "window_end": behavior["window_end"],

        "total_packets": behavior["total_packets"],

        "analyzed_packets": behavior["analyzed_packets"],

        "excluded_packets": behavior["excluded_packets"],

        "analyzed_bytes": behavior["analyzed_bytes"],

        "total_flows": behavior["total_flows"],

        "total_hosts": behavior["total_hosts"],

        "capture": capture,

        "detection_summary": detection["summary"],

        "storage": storage
    }

    LOGGER.info(
        "Cycle completed: %s",
        json.dumps(result)
    )

    return result


def run_capture_cycle():

    validate_live_settings()

    start = utc_now()

    LOGGER.info(
        "Starting bounded packet capture."
    )

    if _worker:
        _worker.phase("capturing", settings.CAPTURE_TIMEOUT + settings.DUMPCAP_SHUTDOWN_TIMEOUT + 20)
    capture = capture_batch()
    if _worker:
        _worker.phase("analysing", 90)

    end = utc_now()

    # Verify capture completion.

    if not isinstance(capture, dict):

        raise RuntimeError(
            "Capture did not return batch statistics."
        )

    if capture.get("stop_reason") == "Stopped by user":

        raise KeyboardInterrupt

    if capture.get("stop_reason") not in (
        "Packet limit reached",
        "Capture stream completed"
    ):

        raise RuntimeError(
            "Capture batch did not complete successfully."
        )

    count = capture.get("packets_stored")

    if (
        type(count) is not int

        or count < 0

        or capture.get("storage_failures") != 0
    ):

        raise RuntimeError(
            "Capture storage statistics are invalid."
        )

    result = run_analysis_cycle(
        start,
        end,
        capture
    )
    if _worker:
        _worker.last_packets = count
    return result


# 4. Autonomous scheduling

def validate_schedule(
    cycles,
    interval
):

    if cycles is not None and (
        type(cycles) is not int

        or not 1 <= cycles <= 1000
    ):

        raise ValueError(
            "Cycles must be an integer from 1 to 1000."
        )

    if (
        type(interval) not in (int, float)

        or not math.isfinite(interval)

        or not 0 < interval <= 3600
    ):

        raise ValueError(
            "Interval must be greater than 0 "
            "and at most 3600 seconds."
        )


def run_live(
    cycles=1,
    interval=DEFAULT_INTERVAL
):

    validate_schedule(
        cycles,
        interval
    )

    validate_live_settings()

    completed = 0

    consecutive_failures = 0

    while cycles is None or completed < cycles:

        try:

            run_capture_cycle()

        except Exception:

            consecutive_failures += 1
            if _worker:
                _worker.failures = consecutive_failures

            LOGGER.exception(
                "Capture/analysis cycle failed "
                "(%d consecutive failures).",

                consecutive_failures
            )

            # Finite runs fail immediately.
            # Continuous mode permits limited retries.

            if cycles is not None or (
                consecutive_failures
                >= MAX_CONSECUTIVE_FAILURES
            ):

                raise

        else:

            completed += 1

            consecutive_failures = 0

        # Wait before starting the next cycle.

        if cycles is None or completed < cycles:

            if _worker:
                _worker.completed = completed
                _worker.failures = consecutive_failures
                _worker.phase("retrying" if consecutive_failures else "waiting", interval + 15)
            time.sleep(interval)

    return completed


# 5. Command-line entry point and shutdown

def monitored_loop(interval):
    global _worker
    with Heartbeat() as worker:
        _worker = worker
        try:
            return run_live(None, interval)
        finally:
            _worker = None


def main(argv=None):

    parser = argparse.ArgumentParser(

        description=(
            "Autonomous network traffic analysis bot."
        )
    )

    modes = parser.add_mutually_exclusive_group()

    modes.add_argument(
        "--analyze-only",
        action="store_true"
    )

    modes.add_argument(
        "--continuous",
        action="store_true"
    )

    parser.add_argument(
        "--cycles",
        type=int
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_INTERVAL
    )

    parser.add_argument("--start-time")

    parser.add_argument("--end-time")

    args = parser.parse_args(argv)

    if args.analyze_only and args.cycles is not None:

        parser.error(
            "--cycles cannot be used with --analyze-only."
        )

    if args.continuous and args.cycles is not None:

        parser.error(
            "--continuous cannot be used with --cycles."
        )

    if not args.analyze_only and (
        args.start_time is not None

        or args.end_time is not None
    ):

        parser.error(
            "Historical timestamps require --analyze-only."
        )

    cycles = (
        None
        if args.continuous
        else (
            args.cycles
            if args.cycles is not None
            else 1
        )
    )

    try:

        validate_schedule(
            cycles,
            args.interval
        )

        if not args.analyze_only:

            validate_live_settings()

    except ValueError as error:

        parser.error(str(error))

    handlers = []

    try:

        handlers = configure_logging()

        LOGGER.info(
            "Network traffic bot started."
        )

        db_manager.initialize_database()

        if args.analyze_only:

            run_analysis_cycle(
                args.start_time,
                args.end_time
            )

        elif args.continuous:

            monitored_loop(args.interval)

        else:

            run_live(
                cycles,
                args.interval
            )

        LOGGER.info(
            "Network traffic bot finished successfully."
        )

        return 0

    except KeyboardInterrupt:

        LOGGER.info(
            "Shutdown requested. Bot stopped."
        )

        return 130

    except Exception as error:

        if handlers:

            LOGGER.exception(
                "Bot failed: %s",
                error
            )

        else:

            print(
                f"Bot failed: {error}",
                file=sys.stderr
            )

        return 1

    finally:

        close_logging(handlers)


def handle_sigterm(signum, frame):

    raise KeyboardInterrupt


if __name__ == "__main__":

    signal.signal(
        signal.SIGTERM,
        handle_sigterm
    )

    raise SystemExit(main())
