import io
import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import redirect_stdout

from database import db_manager

from analysis.traffic_statistics import (
    get_traffic_statistics,
    display_traffic_statistics
)


class TestTrafficStatistics(unittest.TestCase):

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
            self.database_directory / "test_statistics.db"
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
        packet_size=98,
        timestamp="2026-12-20T10:00:00.000000+00:00"
    ):
        """Create predictable packet metadata for testing."""

        return {
            "timestamp": timestamp,
            "source_ip": "192.168.195.20",
            "destination_ip": "192.168.195.130",
            "protocol": "ICMP",
            "source_port": None,
            "destination_port": None,
            "packet_size": packet_size,
            "tcp_flags": None,
            "icmp_type": 8,
            "icmp_code": 0
        }


    def insert_test_packet(
        self,
        packet_size=98,
        timestamp="2026-12-20T10:00:00.000000+00:00"
    ):
        """Insert synthetic packet metadata."""

        packet_data = self.create_packet(
            packet_size=packet_size,
            timestamp=timestamp
        )

        return db_manager.insert_packet(
            packet_data
        )


    # 3. Empty database testing

    def test_empty_database(self):
        """Verify statistics when no packets exist."""

        statistics = get_traffic_statistics()

        expected = {
            "total_packets": 0,
            "total_bytes": 0,
            "average_packet_size": 0,
            "minimum_packet_size": 0,
            "maximum_packet_size": 0,
            "first_packet_timestamp": None,
            "last_packet_timestamp": None,
            "capture_duration_seconds": 0.0
        }

        self.assertEqual(
            statistics,
            expected
        )


    # 4. Single packet testing

    def test_single_packet(self):
        """Verify statistics for a single packet."""

        timestamp = (
            "2026-12-20T10:00:00.000000+00:00"
        )

        self.insert_test_packet(
            packet_size=98,
            timestamp=timestamp
        )

        statistics = get_traffic_statistics()

        expected = {
            "total_packets": 1,
            "total_bytes": 98,
            "average_packet_size": 98.0,
            "minimum_packet_size": 98,
            "maximum_packet_size": 98,
            "first_packet_timestamp": timestamp,
            "last_packet_timestamp": timestamp,
            "capture_duration_seconds": 0.0
        }

        self.assertEqual(
            statistics,
            expected
        )


    # 5. Multiple packet testing

    def test_multiple_packets(self):
        """Verify aggregate calculations."""

        for packet_size in [98, 98, 42, 60]:

            self.insert_test_packet(
                packet_size=packet_size
            )

        statistics = get_traffic_statistics()

        self.assertEqual(
            statistics["total_packets"],
            4
        )

        self.assertEqual(
            statistics["total_bytes"],
            298
        )

        self.assertEqual(
            statistics["average_packet_size"],
            74.5
        )


    # 6. Average packet size rounding

    def test_average_rounding(self):
        """Verify rounding to two decimal places."""

        for packet_size in [100, 101, 101]:

            self.insert_test_packet(
                packet_size=packet_size
            )

        statistics = get_traffic_statistics()

        self.assertEqual(
            statistics["average_packet_size"],
            100.67
        )


    # 7. Minimum and maximum packet sizes

    def test_minimum_maximum_sizes(self):
        """Verify smallest and largest packet sizes."""

        for packet_size in [98, 1500, 42, 512]:

            self.insert_test_packet(
                packet_size=packet_size
            )

        statistics = get_traffic_statistics()

        self.assertEqual(
            statistics["minimum_packet_size"],
            42
        )

        self.assertEqual(
            statistics["maximum_packet_size"],
            1500
        )


    # 8. Timestamp ordering

    def test_timestamp_ordering(self):
        """Verify chronological ordering of timestamps."""

        timestamps = [
            "2026-12-20T10:00:10.000000+00:00",
            "2026-12-20T10:00:00.000000+00:00",
            "2026-12-20T10:00:05.000000+00:00"
        ]

        for timestamp in timestamps:

            self.insert_test_packet(
                timestamp=timestamp
            )

        statistics = get_traffic_statistics()

        self.assertEqual(
            statistics["first_packet_timestamp"],
            timestamps[1]
        )

        self.assertEqual(
            statistics["last_packet_timestamp"],
            timestamps[0]
        )


    # 9. Traffic duration testing

    def test_capture_duration(self):
        """Verify precise recorded traffic duration."""

        self.insert_test_packet(
            timestamp=(
                "2026-12-20T10:00:00.123456+00:00"
            )
        )

        self.insert_test_packet(
            timestamp=(
                "2026-12-20T10:00:05.654321+00:00"
            )
        )

        statistics = get_traffic_statistics()

        self.assertEqual(
            statistics["capture_duration_seconds"],
            5.530865
        )


    # 10. Zero-byte boundary testing

    def test_zero_byte_packet(self):
        """Verify handling of a valid zero-size record."""

        self.insert_test_packet(
            packet_size=0
        )

        statistics = get_traffic_statistics()

        self.assertEqual(
            statistics["total_packets"],
            1
        )

        self.assertEqual(
            statistics["total_bytes"],
            0
        )

        self.assertEqual(
            statistics["average_packet_size"],
            0
        )

        self.assertEqual(
            statistics["minimum_packet_size"],
            0
        )

        self.assertEqual(
            statistics["maximum_packet_size"],
            0
        )


    # 11. JSON display testing

    def test_json_display(self):
        """Verify terminal output contains valid JSON."""

        self.insert_test_packet(
            packet_size=98
        )

        output = io.StringIO()

        with redirect_stdout(output):

            display_traffic_statistics()

        result = output.getvalue()

        self.assertIn(
            "Network Traffic Analysis Bot",
            result
        )

        self.assertIn(
            "Traffic Statistics",
            result
        )

        json_start = result.index("{")
        json_end = result.rindex("}") + 1

        json_data = result[json_start:json_end]

        statistics = json.loads(json_data)

        self.assertEqual(
            statistics,
            get_traffic_statistics()
        )


    # 12. Read-only analysis testing

    def test_read_only_analysis(self):
        """Verify analysis does not modify stored records."""

        self.insert_test_packet(
            packet_size=98
        )

        self.insert_test_packet(
            packet_size=42
        )

        records_before = (
            db_manager.get_recent_packets()
        )

        count_before = (
            db_manager.get_packet_count()
        )

        first_result = get_traffic_statistics()

        second_result = get_traffic_statistics()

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