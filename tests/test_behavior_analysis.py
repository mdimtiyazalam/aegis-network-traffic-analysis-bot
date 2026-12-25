import io
import json
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from analysis import behavior_analysis as b

from database import db_manager

from tests.test_flow_pipeline import (
    packet,
    sample_packets,
    ts
)


# 1. Shared test helpers

def analyze(packets, end=40):

    return b.build_host_behavior(
        packets,
        ts(0),
        ts(end)
    )


def profiles(result):

    return {
        p["ip_address"]: p
        for p in result["host_profiles"]
    }


# 2. Behavior analysis verification

class TestBehaviorAnalysis(unittest.TestCase):

    def test_complete_accounting(self):

        result = analyze(sample_packets())

        self.assertEqual(result["total_packets"], 7)
        self.assertEqual(result["analyzed_packets"], 6)
        self.assertEqual(result["excluded_packets"], 1)
        self.assertEqual(result["analyzed_bytes"], 1398)
        self.assertEqual(result["total_hosts"], 2)
        self.assertEqual(result["total_flows"], 3)

        records = result["host_profiles"]

        for side in ("sent", "received"):

            self.assertEqual(
                sum(
                    p[side + "_packets"]
                    for p in records
                ),
                6
            )

            self.assertEqual(
                sum(
                    p[side + "_bytes"]
                    for p in records
                ),
                1398
            )

    def test_direction_and_peer_counts(self):

        result = profiles(
            analyze(sample_packets())
        )

        a = result["192.168.195.20"]

        b_host = result["192.168.195.130"]

        self.assertEqual(a["sent_bytes"], 698)
        self.assertEqual(a["received_bytes"], 700)
        self.assertEqual(a["unique_peers"], 1)

        self.assertEqual(
            b_host["peers"],
            ["192.168.195.20"]
        )

    def test_ports_and_tcp_flags(self):

        result = profiles(
            analyze(sample_packets())
        )

        a = result["192.168.195.20"]

        other = result["192.168.195.130"]

        self.assertEqual(
            a["tcp_destination_ports"],
            [2222]
        )

        self.assertEqual(
            a["udp_destination_ports"],
            [53]
        )

        self.assertEqual(a["tcp_syn_packets"], 1)

        self.assertEqual(
            other["tcp_syn_ack_packets"], 1
        )

        self.assertEqual(other["tcp_rst_packets"], 1)

    def test_repeated_syn_targets(self):

        packets = [
            packet(1, 0, flags="S"),

            packet(2, 1, flags="S"),

            packet(
                3, 2,
                flags="S",
                destination_port=443
            ),

            packet(
                4, 3,
                flags="S",
                destination_ip="192.168.195.31"
            ),

            packet(5, 4, flags="SA")
        ]

        host = profiles(
            analyze(packets)
        )["192.168.195.20"]

        self.assertEqual(host["tcp_syn_packets"], 4)

        self.assertEqual(
            host["tcp_syn_target_count"], 3
        )

        self.assertEqual(
            host["tcp_syn_unique_hosts"], 2
        )

        self.assertEqual(
            host["tcp_syn_unique_ports"], 2
        )

    def test_flow_characteristics(self):

        result = profiles(
            analyze(sample_packets())
        )

        host = result["192.168.195.20"]

        self.assertEqual(host["flow_count"], 3)
        self.assertEqual(host["completed_flows"], 3)
        self.assertEqual(host["active_flows"], 0)
        self.assertEqual(host["first_sender_flows"], 3)
        self.assertEqual(host["single_packet_flows"], 1)
        self.assertEqual(host["unidirectional_flows"], 1)

    def test_active_flow(self):

        host = profiles(
            analyze([packet(1)], end=1)
        )["192.168.195.20"]

        self.assertEqual(host["active_flows"], 1)
        self.assertEqual(host["completed_flows"], 0)

    def test_rate_denominator(self):

        host = profiles(
            analyze(
                [packet(1, size=100)],
                end=2
            )
        )["192.168.195.20"]

        self.assertEqual(
            host["sent_packets_per_second"], 0.5
        )

        self.assertEqual(
            host["sent_bits_per_second"], 400
        )

    def test_same_address(self):

        result = analyze([
            packet(
                1,
                destination_ip="192.168.195.20"
            )
        ])

        host = result["host_profiles"][0]

        self.assertEqual(result["total_hosts"], 1)
        self.assertEqual(host["sent_packets"], 1)
        self.assertEqual(host["received_packets"], 1)
        self.assertEqual(host["flow_count"], 1)
        self.assertEqual(host["unique_peers"], 0)
        self.assertEqual(host["protocols"]["TCP"], 1)

    def test_scope(self):

        result = analyze([
            packet(
                1,
                destination_ip="203.0.113.1"
            ),

            packet(
                2, 1,
                protocol="IPv6"
            ),

            packet(
                3, 2,
                protocol="UDP",
                destination_ip="224.0.0.1"
            )
        ])

        summary = result["host_scope_distribution"]

        self.assertEqual(
            summary,
            {
                "Internal": 1,
                "External": 1,
                "Unknown": 2,
                "Special": 1
            }
        )

    def test_invalid_and_empty(self):

        result = analyze([
            packet(1, source_ip="invalid"),

            packet(2, 1, protocol="ARP")
        ])

        self.assertEqual(result["invalid_packets"], 1)

        self.assertEqual(
            result["unsupported_packets"], 1
        )

        self.assertEqual(
            result["host_profiles"], []
        )

        self.assertEqual(
            analyze([])["total_flows"], 0
        )

    def test_exact_window_boundary(self):

        result = analyze(
            [packet(1, 0)],
            end=1
        )

        self.assertEqual(
            result["analyzed_packets"], 1
        )

        with self.assertRaises(ValueError):

            analyze(
                [packet(1, 1)],
                end=1
            )

    def test_json_and_repeatability(self):

        result = analyze(sample_packets())

        self.assertEqual(
            json.loads(json.dumps(result)),
            result
        )

        self.assertEqual(
            analyze(sample_packets()),
            result
        )

    def test_database_and_cli(self):

        with TemporaryDirectory() as tmp:

            with patch.multiple(
                db_manager,
                DATABASE_DIRECTORY=Path(tmp),
                DATABASE_PATH=Path(tmp) / "test.db"
            ):

                with redirect_stdout(io.StringIO()):

                    db_manager.initialize_database()

                for p in sample_packets():

                    db_manager.insert_packet(p)

                result = b.get_behavior_analysis(
                    ts(0),
                    ts(40)
                )

                self.assertEqual(
                    result["packet_retrieval"]["total_packets"],
                    7
                )

                self.assertEqual(
                    result["total_hosts"], 2
                )

                output = io.StringIO()

                with redirect_stdout(output):

                    code = b.main([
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