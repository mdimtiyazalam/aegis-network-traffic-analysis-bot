import io
import json
import sqlite3
import unittest

from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from analysis import flow_analysis as f
from database import db_manager
from config import settings


# 1. Controlled testing environment

BASE = datetime(
    2026, 12, 21, 8, 0,
    tzinfo=timezone.utc
)


def ts(seconds=0):
    return (BASE + timedelta(seconds=seconds)).isoformat(
        timespec="microseconds"
    )


def packet(
    packet_id,
    seconds=0,
    protocol="TCP",
    size=100,
    flags="A",
    reverse=False,
    **overrides
):
    ports = {
        "TCP": (45000, 2222),
        "UDP": (53000, 53)
    }

    sport, dport = ports.get(
        protocol, (None, None)
    )

    src, dst = "192.168.195.20", "192.168.195.130"

    if protocol == "IPv6":
        src, dst = "2001:db8::1", "2001:db8::2"

    if reverse:
        src, dst = dst, src
        sport, dport = dport, sport

    result = {
        "id": packet_id,
        "timestamp": ts(seconds),
        "source_ip": src,
        "destination_ip": dst,
        "protocol": protocol,
        "source_port": sport,
        "destination_port": dport,
        "packet_size": size,
        "tcp_flags": flags if protocol == "TCP" else None,
        "icmp_type": None,
        "icmp_code": None
    }

    result.update(overrides)

    return result


def sample_packets():
    return [
        packet(1, 0, flags="S"),
        packet(2, 1, flags="SA", reverse=True),
        packet(3, 2, protocol="UDP", size=500),
        packet(4, 3, protocol="UDP", size=500, reverse=True),
        packet(5, 4, protocol="ICMP", size=98),
        packet(6, 5, flags="RA", reverse=True),
        packet(7, 6, protocol="ARP")
    ]


# 2. Flow lifecycle and timeout tests

class TestFlowLifecycle(unittest.TestCase):

    def test_flag_parsing(self):

        self.assertEqual(
            f.parse_tcp_flags("sAa?"),
            {"S", "A"}
        )

        self.assertEqual(
            f.parse_tcp_flags(None),
            set()
        )

        with self.assertRaises(ValueError):
            f.parse_tcp_flags(123)

    def test_fin_ack_closure(self):

        packets = [
            packet(1, 0, flags="S"),
            packet(2, 1, flags="SA", reverse=True),
            packet(3, 2, flags="A"),
            packet(4, 3, flags="FA"),
            packet(5, 4, flags="A", reverse=True),
            packet(6, 5, flags="FA", reverse=True)
        ]

        state = f.reconstruct_flows(packets)

        flow = f.collect_flow_records(state)[0]

        self.assertEqual(flow["state"], "Active")

        f.process_flow_packet(
            state,
            packet(7, 6)
        )

        self.assertEqual(flow["state"], "TCP Closed")
        self.assertEqual(flow["closed_at"], ts(6))

        self.assertEqual(
            flow["tcp_flag_counts"]["FIN"], 2
        )

        self.assertEqual(
            flow["forward_tcp_flag_counts"]["FIN"], 1
        )

        self.assertTrue(flow["forward_fin_ack_observed"])
        self.assertTrue(flow["reverse_fin_ack_observed"])

    def test_reset_and_recreation(self):

        state = f.reconstruct_flows([
            packet(1, flags="R"),
            packet(2, 1, flags="S")
        ])

        old = state["completed_flows"][0]

        new = next(
            iter(state["active_flows"].values())
        )

        self.assertEqual(old["state"], "TCP Reset")
        self.assertTrue(old["tcp_reset_seen"])

        self.assertNotEqual(
            old["flow_id"], new["flow_id"]
        )

        self.assertEqual(
            old["flow_key"], new["flow_key"]
        )

    def test_idle_boundaries(self):

        for protocol, timeout in settings.FLOW_IDLE_TIMEOUTS.items():

            with self.subTest(protocol=protocol):

                p = packet(1, protocol=protocol)

                flow = f.create_flow_record(p)

                f.update_flow_record(flow, p)

                before = deepcopy(flow)

                self.assertIsNone(
                    f.get_flow_expiration(
                        flow,
                        ts(timeout - 0.000001)
                    )
                )

                expiry = f.get_flow_expiration(
                    flow, ts(timeout)
                )

                self.assertEqual(
                    expiry["closed_at"], ts(timeout)
                )

                self.assertEqual(
                    expiry["state"], "Idle Expired"
                )

                self.assertEqual(flow, before)

    def test_active_timeout_and_equal_deadlines(self):

        for last in (180, 299):

            with self.subTest(last=last):

                times = (0, 60, 120, 180)

                if last == 299:
                    times += (240, 299)

                packets = [
                    packet(i, seconds)
                    for i, seconds in enumerate(times, 1)
                ]

                state = f.reconstruct_flows(packets)

                flow = f.collect_flow_records(state)[0]

                self.assertIsNone(
                    f.get_flow_expiration(
                        flow, ts(299.999999)
                    )
                )

                self.assertTrue(
                    f.expire_flow_if_needed(flow, ts(300))
                )

                self.assertEqual(
                    flow["state"], "Active Expired"
                )

                self.assertEqual(
                    flow["closed_at"], ts(300)
                )

                self.assertEqual(
                    flow["duration_seconds"], last
                )

                self.assertFalse(
                    f.expire_flow_if_needed(flow, ts(301))
                )

    def test_idle_refresh_and_exact_split(self):

        state = f.reconstruct_flows([
            packet(1, 0, "UDP"),
            packet(2, 29, "UDP"),
            packet(3, 59, "UDP")
        ])

        old = state["completed_flows"][0]

        self.assertEqual(old["packet_count"], 2)
        self.assertEqual(old["closed_at"], ts(59))
        self.assertEqual(len(state["active_flows"]), 1)

    def test_global_expiration(self):

        state = f.reconstruct_flows([
            packet(1, 0, "ICMP"),
            packet(2, 0, "UDP"),
            packet(3, 31)
        ])

        self.assertEqual(
            [
                x["closed_at"]
                for x in state["completed_flows"]
            ],
            [ts(10), ts(30)]
        )

        self.assertEqual(len(state["active_flows"]), 1)

    def test_watermark_and_ordering(self):

        state = f.reconstruct_flows([
            packet(1, 0)
        ])

        f.expire_active_flows(state, ts(5))

        before = deepcopy(state)

        with self.assertRaises(ValueError):
            f.process_flow_packet(state, packet(2, 4))

        with self.assertRaises(ValueError):
            f.expire_active_flows(state, ts(4))

        self.assertEqual(state, before)

        f.process_flow_packet(state, packet(2, 5))

        before = deepcopy(state)

        with self.assertRaises(ValueError):
            f.process_flow_packet(state, packet(2, 5))

        self.assertEqual(state, before)

    def test_window_finalization(self):

        state = f.reconstruct_flows([
            packet(1, 0, "ICMP")
        ])

        with self.assertRaises(ValueError):
            f.finalize_flow_window(state, ts(0))

        result = f.finalize_flow_window(
            state, ts(10)
        )

        self.assertEqual(
            result["expired_during_finalization"], 1
        )

        self.assertEqual(
            result["completed_flows"], 1
        )

        self.assertEqual(
            f.finalize_flow_window(
                state, ts(10)
            )["expired_during_finalization"],
            0
        )

    def test_microsecond_rates(self):

        state = f.reconstruct_flows([
            packet(1, 0, size=100),
            packet(2, 0.000001, size=200)
        ])

        flow = f.collect_flow_records(state)[0]

        self.assertEqual(
            flow["duration_seconds"], 0.000001
        )

        self.assertEqual(flow["average_packet_size"], 150)

        self.assertEqual(
            flow["packets_per_second"], 2000000
        )

        self.assertEqual(
            flow["bits_per_second"], 2400000000
        )


# 3. Flow statistics and analysis output tests

class TestFlowAnalysisResults(unittest.TestCase):

    def setUp(self):

        self.state = f.reconstruct_flows(
            sample_packets()
        )

        f.finalize_flow_window(
            self.state, ts(40)
        )

    def test_packet_exclusion(self):

        bad = [
            None,
            {},
            packet(1, source_ip="invalid"),
            packet(2, size=-1),
            packet(3, timestamp="invalid"),
            packet(4, flags=1),
            packet(5, protocol="ARP")
        ]

        state = f.reconstruct_flows(bad)

        self.assertEqual(state["invalid_packets"], 6)
        self.assertEqual(state["unsupported_packets"], 1)
        self.assertEqual(state["excluded_packets"], 7)
        self.assertEqual(state["analyzed_packets"], 0)

    def test_consistency(self):

        result = f.validate_flow_consistency(
            self.state
        )

        self.assertTrue(result["consistent"])
        self.assertEqual(result["total_flows"], 3)
        self.assertEqual(result["verified_packets"], 6)
        self.assertEqual(result["verified_bytes"], 1398)

    def test_corrupted_state_rejected(self):

        for field in (
            "total_packets",
            "analyzed_bytes",
            "excluded_packets"
        ):

            with self.subTest(field=field):

                state = deepcopy(self.state)

                state[field] += 1

                with self.assertRaises(ValueError):
                    f.validate_flow_consistency(state)

        state = deepcopy(self.state)

        f.collect_flow_records(
            state
        )[0]["forward_bytes"] += 1

        with self.assertRaises(ValueError):
            f.validate_flow_consistency(state)

    def test_overall_statistics(self):

        stats = f.get_overall_flow_statistics(
            self.state
        )

        self.assertEqual(stats["completed_flows"], 3)
        self.assertEqual(stats["bidirectional_flows"], 2)
        self.assertEqual(stats["single_packet_flows"], 1)

        self.assertEqual(
            stats["analysis_coverage_percentage"],
            85.71
        )

        self.assertEqual(
            stats["average_bytes_per_flow"], 466
        )

    def test_distributions(self):

        result = f.get_protocol_lifecycle_distribution(
            self.state
        )

        protocols = result["protocol_distribution"]
        lifecycle = result["lifecycle_distribution"]

        self.assertEqual(
            protocols["total_categories"], 3
        )

        self.assertEqual(
            protocols["dominant_by_packets"], "TCP"
        )

        self.assertEqual(
            protocols["dominant_by_bytes"], "UDP"
        )

        self.assertEqual(
            lifecycle["dominant_by_flows"],
            "Idle Expired"
        )

        self.assertEqual(lifecycle["total_packets"], 6)
        self.assertEqual(lifecycle["total_bytes"], 1398)

        with self.assertRaises(ValueError):
            f.get_flow_distribution(self.state, "invalid")

    def test_rankings_and_highlights(self):

        expected = {
            "packet_count": "TCP",
            "total_bytes": "UDP",
            "duration_seconds": "TCP",
            "packets_per_second": "UDP",
            "bytes_per_second": "UDP",
            "bits_per_second": "UDP",
            "average_packet_size": "UDP"
        }

        for field, protocol in expected.items():

            with self.subTest(field=field):

                result = f.rank_flows(
                    self.state, field, limit=1
                )

                self.assertEqual(
                    result["top_flow"]["protocol"],
                    protocol
                )

                self.assertEqual(
                    result["returned_flows"], 1
                )

                self.assertTrue(result["truncated"])

        characteristics = f.get_traffic_characteristics(
            self.state
        )

        self.assertEqual(
            characteristics["available_characteristics"], 7
        )

        self.assertEqual(
            characteristics["highlights"]["largest_flow"]["value"],
            1000
        )

    def test_zero_duration_and_ties(self):

        state = f.reconstruct_flows([
            packet(1, 0),
            packet(2, 1, source_port=45001)
        ])

        self.assertIsNone(
            f.rank_flows(
                state, "bits_per_second"
            )["top_flow"]
        )

        result = f.rank_flows(
            state, "total_bytes"
        )

        self.assertEqual(
            result["top_flow"]["source_port"], 45000
        )

        self.assertEqual(
            f.get_traffic_characteristics(
                state
            )["unavailable_characteristics"],
            3
        )

    def test_serialization_and_limits(self):

        before = deepcopy(self.state)

        details = f.get_detailed_flow_records(
            self.state, limit=1
        )

        self.assertEqual(details["total_flows"], 3)
        self.assertEqual(details["omitted_flows"], 2)
        self.assertTrue(details["truncated"])

        record = details["flows"][0]

        self.assertEqual(record["protocol"], "TCP")

        self.assertEqual(
            json.loads(json.dumps(details)),
            details
        )

        record["tcp_flag_counts"]["SYN"] = 999

        self.assertEqual(self.state, before)

        icmp = next(
            x for x in f.collect_flow_records(self.state)
            if x["protocol"] == "ICMP"
        )

        self.assertIsNone(
            f.serialize_flow_record(icmp)["bits_per_second"]
        )

    def test_empty_analysis(self):

        state = f.reconstruct_flows([])

        aggregate = f.get_aggregate_flow_analysis(state)

        self.assertTrue(
            aggregate["consistency"]["consistent"]
        )

        self.assertEqual(
            aggregate["overall_statistics"]["total_flows"],
            0
        )

        self.assertEqual(
            aggregate["traffic_characteristics"][
                "available_characteristics"
            ],
            0
        )

        self.assertEqual(
            f.get_detailed_flow_records(state)["flows"],
            []
        )

    def test_parameters(self):

        validators = (
            (
                f.validate_flow_result_limit,
                settings.FLOW_MAX_RESULT_LIMIT
            ),
            (
                f.validate_flow_ranking_limit,
                settings.FLOW_MAX_RANKING_LIMIT
            )
        )

        for validator, maximum in validators:

            for value in (
                True, 0, -1, maximum + 1,
                1.5, "1", None
            ):

                with self.subTest(
                    value=value,
                    validator=validator.__name__
                ):

                    with self.assertRaises(ValueError):
                        validator(value)

            self.assertEqual(
                validator(maximum), maximum
            )

        for start, end in (
            (ts(0), ts(0)),
            (ts(1), ts(0)),
            (ts(0), ts(86401)),
            ("invalid", ts(5))
        ):

            with self.assertRaises(ValueError):
                f.validate_flow_window(start, end)

        start, end = f.resolve_flow_window(
            end_time=ts(0)
        )

        self.assertEqual(
            (end - start).total_seconds(),
            settings.FLOW_DEFAULT_WINDOW_SECONDS
        )


# 4. Temporary database and full pipeline tests

class TestFlowDatabasePipeline(unittest.TestCase):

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

    def insert(self, packets):

        for p in packets:
            db_manager.insert_packet(p)

    def test_retrieval_exact_boundaries(self):

        self.insert([
            packet(1, 2.499999),
            packet(2, 0.499999),
            packet(3, 0.5),
            packet(4, 2.5),
            packet(5, 1),
            packet(6, 1),
            packet(
                7,
                timestamp="2026-12-21T08:00:01-invalid"
            )
        ])

        result = f.get_flow_window_packets(
            ts(0.5), ts(2.5)
        )

        self.assertEqual(
            [x["id"] for x in result["packets"]],
            [3, 5, 6, 1]
        )

        self.assertEqual(
            result["invalid_candidate_timestamps"], 1
        )

        self.assertEqual(
            result["outside_window_packets"], 2
        )

        self.assertEqual(
            result["candidate_packets"], 7
        )

        self.assertEqual(
            db_manager.get_packet_count(), 7
        )

    def test_timezone_equivalence(self):

        self.insert([packet(1, 1)])

        a = f.get_flow_window_packets(
            ts(0), ts(2)
        )

        b = f.get_flow_window_packets(
            "2026-12-21T13:30:00+05:30",
            "2026-12-21T13:30:02+05:30"
        )

        self.assertEqual(a, b)

    def test_complete_pipeline(self):

        self.insert(sample_packets())

        result = f.get_flow_analysis(
            ts(0),
            ts(40),
            limit=1,
            ranking_limit=1
        )

        self.assertEqual(len(result), 10)

        self.assertEqual(
            result["packet_retrieval"]["retrieved_packets"],
            7
        )

        self.assertEqual(
            result["flow_processing"]["analyzed_packets"],
            6
        )

        self.assertEqual(
            result["consistency"]["verified_bytes"],
            1398
        )

        self.assertEqual(
            result["lifecycle_summary"]["total_flows"],
            3
        )

        self.assertEqual(
            result["detailed_flows"]["returned_flows"],
            1
        )

        self.assertEqual(
            result["overall_statistics"]["total_flows"],
            3
        )

        self.assertEqual(
            json.loads(json.dumps(result)),
            result
        )

        self.assertEqual(
            db_manager.get_packet_count(), 7
        )

    def test_empty_database(self):

        result = f.get_flow_analysis(
            ts(0), ts(40)
        )

        self.assertEqual(
            result["flow_processing"]["total_packets"], 0
        )

        self.assertTrue(
            result["consistency"]["consistent"]
        )

    def test_cli_json(self):

        self.insert(sample_packets())

        for compact in (False, True):

            args = [
                "--start-time", ts(0),
                "--end-time", ts(40)
            ]

            if compact:
                args.append("--compact")

            output = io.StringIO()

            with redirect_stdout(output):
                self.assertEqual(f.main(args), 0)

            self.assertEqual(
                json.loads(output.getvalue())[
                    "consistency"
                ]["total_flows"],
                3
            )

            if compact:

                self.assertEqual(
                    len(output.getvalue().splitlines()), 1
                )

    def test_cli_invalid_arguments(self):

        with redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as cm:

            f.main(["--limit", "0"])

        self.assertEqual(cm.exception.code, 2)

    def test_cli_database_failure(self):

        with patch.object(
            db_manager,
            "get_connection",
            side_effect=sqlite3.OperationalError(
                "test failure"
            )
        ):

            error = io.StringIO()

            with redirect_stderr(error), \
                    self.assertRaises(SystemExit) as cm:

                f.main([
                    "--start-time", ts(0),
                    "--end-time", ts(40)
                ])

            self.assertEqual(cm.exception.code, 1)

            self.assertIn(
                "Flow analysis failed",
                error.getvalue()
            )


if __name__ == "__main__":

    unittest.main()