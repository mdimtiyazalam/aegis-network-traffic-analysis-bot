import io
import json
import unittest

from contextlib import redirect_stdout
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from analysis.behavior_analysis import build_host_behavior

from detection import anomaly_detection as d

from database import db_manager

from tests.test_flow_pipeline import (
    packet,
    sample_packets,
    ts
)


# 1. Shared synthetic test helpers

def detect(packets, end=40, **settings):

    analysis = build_host_behavior(
        packets,
        ts(0),
        ts(end)
    )

    return d.detect_behavior(
        analysis,
        d.DetectionThresholds(**settings)
    )


def rule(result, name):

    return [
        alert

        for alert in result["alerts"]

        if alert["rule_id"] == name
    ]


# 2. Complete detection engine tests

class TestAnomalyDetection(unittest.TestCase):

    def test_normal_traffic(self):

        result = detect(sample_packets())

        self.assertEqual(
            result["summary"]["analyzed_packets"], 6
        )

        self.assertEqual(
            result["summary"]["total_alerts"], 0
        )

    def test_empty_window(self):

        result = detect([])

        self.assertEqual(
            result["summary"]["total_hosts"], 0
        )

        self.assertEqual(result["alerts"], [])

    def test_vertical_threshold(self):

        packets = [
            packet(
                i + 1,
                i * 0.01,
                flags="S",
                destination_port=10000 + i
            )

            for i in range(20)
        ]

        self.assertFalse(
            rule(
                detect(packets[:-1]),
                "TCP_VERTICAL_SCAN"
            )
        )

        matches = rule(
            detect(packets),
            "TCP_VERTICAL_SCAN"
        )

        self.assertEqual(len(matches), 1)

        self.assertEqual(
            matches[0]["evidence"]["unique_ports"], 20
        )

    def test_horizontal_threshold(self):

        packets = [
            packet(
                i + 1,
                i * 0.01,
                flags="S",
                destination_ip=f"192.168.195.{31 + i}"
            )

            for i in range(10)
        ]

        self.assertFalse(
            rule(
                detect(packets[:-1]),
                "TCP_HORIZONTAL_SCAN"
            )
        )

        matches = rule(
            detect(packets),
            "TCP_HORIZONTAL_SCAN"
        )

        self.assertEqual(len(matches), 1)

        self.assertEqual(
            matches[0]["evidence"]["unique_hosts"], 10
        )

    def test_distinct_targets_and_syn_ack(self):

        packets = [
            packet(1, 0, flags="S"),

            packet(2, 1, flags="S"),

            packet(
                3, 2,
                flags="SA",
                destination_port=443
            ),

            packet(
                4, 3,
                flags="A",
                destination_port=80
            )
        ]

        result = detect(
            packets,
            vertical_scan_ports=2
        )

        self.assertFalse(
            rule(result, "TCP_VERTICAL_SCAN")
        )

    def test_syn_rate_and_minimum(self):

        packets = [
            packet(1, 0, flags="S"),
            packet(2, 0.5, flags="S")
        ]

        config = {
            "syn_min_packets": 2,
            "syn_packets_per_second": 2
        }

        self.assertFalse(
            rule(
                detect(packets, end=2, **config),
                "HIGH_TCP_SYN_ACTIVITY"
            )
        )

        self.assertFalse(
            rule(
                detect(packets[:1], end=0.5, **config),
                "HIGH_TCP_SYN_ACTIVITY"
            )
        )

        self.assertEqual(
            len(
                rule(
                    detect(packets, end=1, **config),
                    "HIGH_TCP_SYN_ACTIVITY"
                )
            ),
            1
        )

    def test_traffic_rate_both_directions(self):

        packets = [
            packet(1, 0, size=100),
            packet(2, 0.5, size=100)
        ]

        result = detect(
            packets,
            end=1,
            traffic_min_packets=2,
            traffic_packets_per_second=2
        )

        matches = rule(
            result,
            "HIGH_TRAFFIC_VOLUME"
        )

        self.assertEqual(len(matches), 2)

        self.assertEqual(
            {a["subject"] for a in matches},
            {"sent", "received"}
        )

    def test_bit_rate_alternative(self):

        result = detect(
            [packet(1, 0, size=1000)],

            end=1,

            traffic_min_packets=1,

            traffic_packets_per_second=100,

            traffic_bits_per_second=8000
        )

        self.assertEqual(
            len(rule(result, "HIGH_TRAFFIC_VOLUME")),
            2
        )

    def test_reset_ratio(self):

        packets = [
            packet(1, 0, flags="R"),

            packet(2, 1, flags="R"),

            packet(3, 2),

            packet(4, 3)
        ]

        matches = rule(
            detect(
                packets,
                reset_min_packets=2,
                reset_min_ratio=0.5
            ),

            "HIGH_TCP_RESET_ACTIVITY"
        )

        self.assertEqual(len(matches), 1)

        self.assertEqual(
            matches[0]["evidence"]["rst_share"], 0.5
        )

        self.assertFalse(
            rule(
                detect(
                    packets,
                    reset_min_packets=2,
                    reset_min_ratio=0.6
                ),

                "HIGH_TCP_RESET_ACTIVITY"
            )
        )

    def test_one_way_ratio(self):

        packets = [
            packet(1, 0),

            packet(
                2, 1,
                source_port=45001
            )
        ]

        matches = rule(
            detect(
                packets,
                one_way_min_flows=2,
                one_way_min_ratio=1
            ),

            "HIGH_ONE_WAY_FLOW_RATIO"
        )

        self.assertEqual(len(matches), 2)

        self.assertTrue(
            all(
                a["evidence"]["one_way_ratio"] == 1
                for a in matches
            )
        )

    def test_scope_exclusion(self):

        result = detect([
            packet(1, protocol="IPv6")
        ])

        self.assertEqual(
            result["summary"]["skipped_hosts"], 2
        )

        self.assertEqual(
            result["alerts"], []
        )

    def test_invalid_configuration(self):

        for kwargs in (
            {"vertical_scan_ports": 0},

            {"horizontal_scan_hosts": True},

            {"syn_packets_per_second": float("nan")},

            {"traffic_bits_per_second": float("inf")},

            {"reset_min_ratio": 1.1},

            {"one_way_min_ratio": 0}
        ):

            with self.subTest(kwargs=kwargs):

                with self.assertRaises(ValueError):

                    d.DetectionThresholds(**kwargs)

    def test_deterministic_alerts_and_read_only(self):

        analysis = build_host_behavior(
            [packet(1, 0, flags="S")],

            ts(0),

            ts(1)
        )

        before = deepcopy(analysis)

        thresholds = d.DetectionThresholds(
            vertical_scan_ports=1
        )

        a = d.detect_behavior(
            analysis,
            thresholds
        )

        b = d.detect_behavior(
            analysis,
            thresholds
        )

        self.assertEqual(a, b)

        self.assertEqual(analysis, before)

        self.assertEqual(
            len(a["alerts"][0]["alert_id"]), 64
        )

        self.assertEqual(
            json.loads(json.dumps(a)), a
        )

        with self.assertRaises(ValueError):

            d.detect_behavior({
                "analysis_type": "wrong"
            })

    def test_database_and_cli(self):

        with TemporaryDirectory() as directory:

            with patch.multiple(
                db_manager,

                DATABASE_DIRECTORY=Path(directory),

                DATABASE_PATH=Path(directory) / "test.db"
            ):

                with redirect_stdout(io.StringIO()):

                    db_manager.initialize_database()

                for p in sample_packets():

                    db_manager.insert_packet(p)

                result = d.get_detection_analysis(
                    ts(0),
                    ts(40)
                )

                self.assertEqual(
                    result["summary"]["analyzed_packets"], 6
                )

                output = io.StringIO()

                with redirect_stdout(output):

                    code = d.main([
                        "--start-time", ts(0),

                        "--end-time", ts(40),

                        "--compact"
                    ])

                self.assertEqual(code, 0)

                self.assertEqual(
                    json.loads(output.getvalue()),
                    result
                )

                self.assertEqual(
                    db_manager.get_packet_count(), 7
                )


if __name__ == "__main__":

    unittest.main()