import io
import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import redirect_stdout

from database import db_manager

from analysis.protocol_analysis import (
    get_protocol_analysis,
    display_protocol_analysis
)

from analysis.traffic_statistics import (
    get_traffic_statistics
)


class TestProtocolAnalysis(unittest.TestCase):

    # 1. Isolated test environment

    def setUp(self):
        """Create a temporary database before each test."""

        self.temp_directory = TemporaryDirectory()

        self.addCleanup(
            self.temp_directory.cleanup
        )

        self.database_directory = Path(
            self.temp_directory.name
        )

        self.database_path = (
            self.database_directory / "test_protocols.db"
        )

        self.directory_patch = patch.object(
            db_manager,
            "DATABASE_DIRECTORY",
            self.database_directory
        )

        self.directory_patch.start()

        self.addCleanup(
            self.directory_patch.stop
        )

        self.path_patch = patch.object(
            db_manager,
            "DATABASE_PATH",
            self.database_path
        )

        self.path_patch.start()

        self.addCleanup(
            self.path_patch.stop
        )

        with redirect_stdout(io.StringIO()):

            db_manager.initialize_database()


    # 2. Synthetic packet metadata

    def create_packet(
        self,
        protocol="ICMP",
        packet_size=98
    ):
        """Create predictable metadata for different protocols."""

        packet_data = {
            "timestamp": "2026-12-20T10:00:00.000000+00:00",
            "source_ip": "192.168.195.20",
            "destination_ip": "192.168.195.130",
            "protocol": protocol,
            "source_port": None,
            "destination_port": None,
            "packet_size": packet_size,
            "tcp_flags": None,
            "icmp_type": None,
            "icmp_code": None
        }

        if protocol == "TCP":

            packet_data["source_port"] = 45000
            packet_data["destination_port"] = 2222
            packet_data["tcp_flags"] = "S"

        elif protocol == "UDP":

            packet_data["source_port"] = 53000
            packet_data["destination_port"] = 53

        elif protocol == "ICMP":

            packet_data["icmp_type"] = 8
            packet_data["icmp_code"] = 0

        return packet_data


    def insert_test_packet(
        self,
        protocol="ICMP",
        packet_size=98
    ):
        """Insert synthetic protocol metadata."""

        packet_data = self.create_packet(
            protocol=protocol,
            packet_size=packet_size
        )

        return db_manager.insert_packet(
            packet_data
        )


    def get_distribution(self):
        """Return protocol statistics indexed by protocol name."""

        analysis = get_protocol_analysis()

        return {
            entry["protocol"]: entry
            for entry in analysis["protocol_distribution"]
        }


    # 3. Empty database testing

    def test_empty_database(self):
        """Verify protocol analysis without stored packets."""

        analysis = get_protocol_analysis()

        expected = {
            "total_packets": 0,
            "total_bytes": 0,
            "unique_protocols": 0,
            "dominant_protocol": None,
            "protocol_distribution": []
        }

        self.assertEqual(
            analysis,
            expected
        )


    # 4. Single protocol testing

    def test_single_protocol(self):
        """Verify complete distribution for one protocol."""

        self.insert_test_packet("ICMP", 98)
        self.insert_test_packet("ICMP", 98)

        analysis = get_protocol_analysis()

        expected = {
            "total_packets": 2,
            "total_bytes": 196,
            "unique_protocols": 1,
            "dominant_protocol": "ICMP",
            "protocol_distribution": [
                {
                    "protocol": "ICMP",
                    "packet_count": 2,
                    "total_bytes": 196,
                    "average_packet_size": 98.0,
                    "packet_percentage": 100.0,
                    "byte_percentage": 100.0
                }
            ]
        }

        self.assertEqual(
            analysis,
            expected
        )


    # 5. Multiple protocol testing

    def test_multiple_protocols(self):
        """Verify grouping of different protocols."""

        self.insert_test_packet("TCP", 60)
        self.insert_test_packet("TCP", 100)
        self.insert_test_packet("UDP", 80)
        self.insert_test_packet("ICMP", 98)
        self.insert_test_packet("ARP", 42)

        analysis = get_protocol_analysis()

        distribution = self.get_distribution()

        self.assertEqual(
            analysis["total_packets"],
            5
        )

        self.assertEqual(
            analysis["total_bytes"],
            380
        )

        self.assertEqual(
            analysis["unique_protocols"],
            4
        )

        self.assertEqual(
            distribution["TCP"]["packet_count"],
            2
        )

        self.assertEqual(
            set(distribution),
            {"TCP", "UDP", "ICMP", "ARP"}
        )


    # 6. Packet percentage testing

    def test_packet_percentage(self):
        """Verify percentage distribution by packet count."""

        for _ in range(3):

            self.insert_test_packet("TCP", 100)

        self.insert_test_packet("UDP", 100)

        distribution = self.get_distribution()

        self.assertEqual(
            distribution["TCP"]["packet_percentage"],
            75.0
        )

        self.assertEqual(
            distribution["UDP"]["packet_percentage"],
            25.0
        )


    # 7. Byte percentage testing

    def test_byte_percentage(self):
        """Verify percentage distribution by captured bytes."""

        self.insert_test_packet("TCP", 300)
        self.insert_test_packet("UDP", 100)

        distribution = self.get_distribution()

        self.assertEqual(
            distribution["TCP"]["byte_percentage"],
            75.0
        )

        self.assertEqual(
            distribution["UDP"]["byte_percentage"],
            25.0
        )

        self.assertEqual(
            distribution["TCP"]["packet_percentage"],
            50.0
        )

        self.assertEqual(
            distribution["UDP"]["packet_percentage"],
            50.0
        )


    # 8. Average packet size testing

    def test_average_packet_size(self):
        """Verify per-protocol average size and rounding."""

        for packet_size in [100, 101, 101]:

            self.insert_test_packet(
                "TCP",
                packet_size
            )

        self.insert_test_packet("UDP", 60)
        self.insert_test_packet("UDP", 100)

        distribution = self.get_distribution()

        self.assertEqual(
            distribution["TCP"]["average_packet_size"],
            100.67
        )

        self.assertEqual(
            distribution["UDP"]["average_packet_size"],
            80.0
        )


    # 9. Dominant protocol testing

    def test_dominant_protocol(self):
        """Verify dominance is determined by packet count."""

        self.insert_test_packet("TCP", 1500)

        for _ in range(3):

            self.insert_test_packet("ICMP", 98)

        analysis = get_protocol_analysis()

        self.assertEqual(
            analysis["dominant_protocol"],
            "ICMP"
        )


    # 10. Dominant protocol tie testing

    def test_dominant_protocol_tie(self):
        """Verify alphabetical tie-breaking."""

        self.insert_test_packet("UDP", 100)
        self.insert_test_packet("TCP", 100)

        analysis = get_protocol_analysis()

        self.assertEqual(
            analysis["dominant_protocol"],
            "TCP"
        )


    # 11. Protocol ordering testing

    def test_protocol_ordering(self):
        """Verify descending packet count and alphabetical ties."""

        self.insert_test_packet("ARP", 42)

        for _ in range(2):

            self.insert_test_packet("UDP", 80)
            self.insert_test_packet("ICMP", 98)

        for _ in range(3):

            self.insert_test_packet("TCP", 60)

        analysis = get_protocol_analysis()

        protocol_order = [
            entry["protocol"]
            for entry in analysis["protocol_distribution"]
        ]

        self.assertEqual(
            protocol_order,
            ["TCP", "ICMP", "UDP", "ARP"]
        )


    # 12. Zero-byte traffic testing

    def test_zero_byte_traffic(self):
        """Verify safe handling of zero total bytes."""

        self.insert_test_packet("TCP", 0)
        self.insert_test_packet("UDP", 0)

        analysis = get_protocol_analysis()

        self.assertEqual(
            analysis["total_packets"],
            2
        )

        self.assertEqual(
            analysis["total_bytes"],
            0
        )

        for entry in analysis["protocol_distribution"]:

            self.assertEqual(
                entry["byte_percentage"],
                0.0
            )

            self.assertEqual(
                entry["packet_percentage"],
                50.0
            )

            self.assertEqual(
                entry["average_packet_size"],
                0.0
            )


    # 13. Cross-module consistency testing

    def test_statistics_consistency(self):
        """Verify agreement with overall traffic statistics."""

        self.insert_test_packet("TCP", 100)
        self.insert_test_packet("UDP", 80)
        self.insert_test_packet("ICMP", 98)
        self.insert_test_packet("ARP", 42)

        protocol_analysis = get_protocol_analysis()

        traffic_statistics = get_traffic_statistics()

        self.assertEqual(
            protocol_analysis["total_packets"],
            traffic_statistics["total_packets"]
        )

        self.assertEqual(
            protocol_analysis["total_bytes"],
            traffic_statistics["total_bytes"]
        )


    # 14. JSON display testing

    def test_json_display(self):
        """Verify terminal output contains valid JSON."""

        self.insert_test_packet("TCP", 100)

        output = io.StringIO()

        with redirect_stdout(output):

            display_protocol_analysis()

        result = output.getvalue()

        self.assertIn(
            "Network Traffic Analysis Bot",
            result
        )

        self.assertIn(
            "Protocol Analysis",
            result
        )

        json_start = result.index("{")
        json_end = result.rindex("}") + 1

        json_data = result[json_start:json_end]

        analysis = json.loads(json_data)

        self.assertEqual(
            analysis,
            get_protocol_analysis()
        )


    # 15. Read-only analysis testing

    def test_read_only_analysis(self):
        """Verify analysis does not modify stored records."""

        self.insert_test_packet("TCP", 100)
        self.insert_test_packet("UDP", 80)

        records_before = (
            db_manager.get_recent_packets()
        )

        count_before = (
            db_manager.get_packet_count()
        )

        first_result = get_protocol_analysis()

        second_result = get_protocol_analysis()

        records_after = (
            db_manager.get_recent_packets()
        )

        count_after = (
            db_manager.get_packet_count()
        )

        self.assertEqual(
            records_before,
            records_after
        )

        self.assertEqual(
            count_before,
            count_after
        )

        self.assertEqual(
            first_result,
            second_result
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)