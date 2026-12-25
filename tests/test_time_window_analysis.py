import io
import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone

from database import db_manager

from analysis.time_window_analysis import (
    parse_timestamp,
    format_timestamp,
    timestamp_to_microseconds,
    floor_timestamp,
    resolve_window,
    get_time_window_analysis,
    display_time_window_analysis
)

from analysis.traffic_statistics import (
    get_traffic_statistics
)


class TestTimeWindowAnalysis(unittest.TestCase):

    # 1. Isolated testing environment

    def setUp(self):
        """Create a separate database for each test."""

        self.temp_directory = TemporaryDirectory()

        self.addCleanup(
            self.temp_directory.cleanup
        )

        self.database_directory = Path(
            self.temp_directory.name
        )

        self.database_path = (
            self.database_directory
            / "test_time_window_analysis.db"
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

        self.start_time = (
            "2026-12-20T12:00:00+00:00"
        )

        self.end_time = (
            "2026-12-20T12:00:20+00:00"
        )


    # 2. Synthetic packet metadata

    def create_packet(
        self,
        timestamp="2026-12-20T12:00:01.000000+00:00",
        protocol="ICMP",
        packet_size=98
    ):

        packet_data = {
            "timestamp": timestamp,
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
            packet_data["destination_port"] = 443
            packet_data["tcp_flags"] = "S"

        elif protocol == "UDP":

            packet_data["source_port"] = 53000
            packet_data["destination_port"] = 53

        elif protocol == "ICMP":

            packet_data["icmp_type"] = 8
            packet_data["icmp_code"] = 0

        return packet_data


    def insert_test_packet(self, **kwargs):

        return db_manager.insert_packet(
            self.create_packet(**kwargs)
        )


    def analyze(self, **kwargs):

        parameters = {
            "start_time": self.start_time,
            "end_time": self.end_time,
            "bucket_seconds": 5
        }

        parameters.update(kwargs)

        return get_time_window_analysis(
            **parameters
        )


    # 3. Timestamp parsing and conversion


    def test_valid_utc_timestamp(self):

        result = parse_timestamp(
            "2026-12-20T12:00:00+00:00"
        )

        self.assertEqual(
            result,
            datetime(
                2026, 12, 20, 12, 0, 0,
                tzinfo=timezone.utc
            )
        )


    def test_timezone_offset_conversion(self):

        result = parse_timestamp(
            "2026-12-20T17:30:00+05:30"
        )

        self.assertEqual(
            result,
            parse_timestamp(self.start_time)
        )


    def test_datetime_object_parsing(self):

        value = datetime(
            2026, 12, 20, 12, 0, 0,
            tzinfo=timezone.utc
        )

        self.assertEqual(
            parse_timestamp(value),
            value
        )


    def test_invalid_timestamp_strings(self):

        values = [
            "",
            "invalid",
            "2026-13-20T12:00:00+00:00",
            "2026-12-32T12:00:00+00:00"
        ]

        for value in values:

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    parse_timestamp(value)


    def test_naive_timestamp_rejection(self):

        values = [
            "2026-12-20T12:00:00",
            datetime(2026, 12, 20, 12, 0, 0)
        ]

        for value in values:

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    parse_timestamp(value)


    def test_invalid_timestamp_types(self):

        values = [
            None,
            12345,
            True,
            [],
            {}
        ]

        for value in values:

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    parse_timestamp(value)


    def test_timestamp_formatting(self):

        value = parse_timestamp(
            "2026-12-20T17:30:00.123456+05:30"
        )

        self.assertEqual(
            format_timestamp(value),
            "2026-12-20T12:00:00.123456+00:00"
        )


    # 4. Bucket boundary calculations


    def test_epoch_microsecond_conversion(self):

        value = parse_timestamp(
            "1970-01-01T00:00:01.123456+00:00"
        )

        self.assertEqual(
            timestamp_to_microseconds(value),
            1123456
        )


    def test_exact_bucket_boundary(self):

        value = parse_timestamp(
            "2026-12-20T12:00:05+00:00"
        )

        self.assertEqual(
            floor_timestamp(value, 5),
            value
        )


    def test_microsecond_before_boundary(self):

        value = parse_timestamp(
            "2026-12-20T12:00:04.999999+00:00"
        )

        result = floor_timestamp(value, 5)

        self.assertEqual(
            format_timestamp(result),
            "2026-12-20T12:00:00.000000+00:00"
        )


    def test_midnight_boundary(self):

        value = parse_timestamp(
            "2026-12-20T23:59:59.999999+00:00"
        )

        result = floor_timestamp(value, 5)

        self.assertEqual(
            format_timestamp(result),
            "2026-12-20T23:59:55.000000+00:00"
        )


    def test_pre_epoch_boundary(self):

        value = parse_timestamp(
            "1969-12-31T23:59:59.999999+00:00"
        )

        self.assertEqual(
            timestamp_to_microseconds(value),
            -1
        )

        self.assertEqual(
            format_timestamp(
                floor_timestamp(value, 5)
            ),
            "1969-12-31T23:59:55.000000+00:00"
        )


    # 5. Parameter validation


    def test_invalid_bucket_types(self):

        values = [
            None,
            True,
            False,
            "5",
            2.5
        ]

        for value in values:

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    self.analyze(
                        bucket_seconds=value
                    )


    def test_invalid_bucket_range(self):

        for value in [0, -1, 3601]:

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    self.analyze(
                        bucket_seconds=value
                    )


    def test_equal_window_boundaries(self):

        with self.assertRaises(ValueError):

            self.analyze(
                end_time=self.start_time
            )


    def test_reversed_window_boundaries(self):

        with self.assertRaises(ValueError):

            self.analyze(
                start_time=self.end_time,
                end_time=self.start_time
            )


    def test_excessive_window_duration(self):

        with self.assertRaises(ValueError):

            self.analyze(
                end_time=(
                    "2026-12-21T12:00:01+00:00"
                ),
                bucket_seconds=3600
            )


    def test_excessive_bucket_count(self):

        with self.assertRaises(ValueError):

            self.analyze(
                end_time=(
                    "2026-12-20T13:00:00+00:00"
                ),
                bucket_seconds=1
            )


    def test_invalid_empty_bucket_option(self):

        for value in [None, 1, "True", []]:

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    self.analyze(
                        include_empty_buckets=value
                    )


    def test_valid_parameter_limits(self):

        minimum = self.analyze(
            bucket_seconds=1
        )

        maximum = self.analyze(
            end_time="2026-12-21T12:00:00+00:00",
            bucket_seconds=3600
        )

        bucket_limit = self.analyze(
            end_time="2026-12-20T12:24:00+00:00",
            bucket_seconds=1
        )

        self.assertEqual(
            minimum["total_buckets"], 20
        )

        self.assertEqual(
            maximum["total_buckets"], 24
        )

        self.assertEqual(
            maximum["window_duration_seconds"],
            86400.0
        )

        self.assertEqual(
            bucket_limit["total_buckets"],
            1440
        )


    # 6. Default window configuration


    def test_default_window_duration(self):

        start, end = resolve_window(
            None,
            self.end_time,
            10
        )

        self.assertEqual(
            (end - start).total_seconds(),
            300.0
        )


    def test_default_current_time_window(self):

        before = datetime.now(timezone.utc)

        result = get_time_window_analysis()

        after = datetime.now(timezone.utc)

        end = parse_timestamp(
            result["window_end"]
        )

        self.assertTrue(
            before <= end <= after
        )

        self.assertEqual(
            result["window_duration_seconds"],
            300.0
        )

        self.assertEqual(
            result["bucket_duration_seconds"],
            10
        )


    # 7. Database and time-window analysis


    def test_empty_database(self):

        result = self.analyze()

        self.assertEqual(result["total_packets"], 0)
        self.assertEqual(result["total_bytes"], 0)
        self.assertEqual(result["total_buckets"], 4)
        self.assertEqual(result["active_buckets"], 0)
        self.assertEqual(result["empty_buckets"], 4)
        self.assertIsNone(result["peak_packet_bucket"])
        self.assertIsNone(result["peak_byte_bucket"])


    def test_single_packet_analysis(self):

        self.insert_test_packet()

        result = self.analyze()

        self.assertEqual(result["total_packets"], 1)
        self.assertEqual(result["total_bytes"], 98)
        self.assertEqual(result["active_buckets"], 1)
        self.assertEqual(result["empty_buckets"], 3)

        self.assertEqual(
            result["time_buckets"][0]["packet_count"],
            1
        )


    def test_multiple_bucket_distribution(self):

        for second in [1, 6, 11, 16]:

            self.insert_test_packet(
                timestamp=(
                    f"2026-12-20T12:00:{second:02d}"
                    ".000000+00:00"
                )
            )

        result = self.analyze()

        self.assertEqual(result["total_packets"], 4)
        self.assertEqual(result["active_buckets"], 4)

        self.assertEqual(
            [
                bucket["packet_count"]
                for bucket in result["time_buckets"]
            ],
            [1, 1, 1, 1]
        )


    def test_half_open_window_boundaries(self):

        timestamps = [
            "2026-12-20T11:59:59.999999+00:00",
            "2026-12-20T12:00:00.000000+00:00",
            "2026-12-20T12:00:19.999999+00:00",
            "2026-12-20T12:00:20.000000+00:00"
        ]

        for timestamp in timestamps:

            self.insert_test_packet(
                timestamp=timestamp
            )

        result = self.analyze()

        self.assertEqual(result["total_packets"], 2)

        self.assertEqual(
            [
                bucket["packet_count"]
                for bucket in result["time_buckets"]
            ],
            [1, 0, 0, 1]
        )


    def test_exact_bucket_assignment(self):

        timestamps = [
            "2026-12-20T12:00:04.999999+00:00",
            "2026-12-20T12:00:05.000000+00:00",
            "2026-12-20T12:00:05.000001+00:00"
        ]

        for timestamp in timestamps:

            self.insert_test_packet(
                timestamp=timestamp
            )

        result = self.analyze()

        self.assertEqual(
            [
                bucket["packet_count"]
                for bucket in result["time_buckets"]
            ],
            [1, 2, 0, 0]
        )


    def test_partial_bucket_durations(self):

        result = self.analyze(
            start_time="2026-12-20T12:00:02+00:00",
            end_time="2026-12-20T12:00:18+00:00"
        )

        self.assertEqual(
            result["window_duration_seconds"],
            16.0
        )

        self.assertEqual(
            [
                bucket["duration_seconds"]
                for bucket in result["time_buckets"]
            ],
            [3.0, 5.0, 5.0, 3.0]
        )


    def test_empty_bucket_exclusion(self):

        self.insert_test_packet()

        result = self.analyze(
            include_empty_buckets=False
        )

        self.assertEqual(result["total_buckets"], 4)
        self.assertEqual(result["active_buckets"], 1)
        self.assertEqual(result["empty_buckets"], 3)
        self.assertEqual(result["returned_buckets"], 1)
        self.assertEqual(len(result["time_buckets"]), 1)


    def test_invalid_candidate_timestamp(self):

        self.insert_test_packet(
            timestamp=(
                "2026-12-20T12:00:01.invalid"
            )
        )

        self.insert_test_packet()

        result = self.analyze()

        self.assertEqual(
            result["invalid_candidate_timestamps"],
            1
        )

        self.assertEqual(result["total_packets"], 1)
        self.assertEqual(db_manager.get_packet_count(), 2)


    # 8. Traffic statistics and peak activity


    def test_overall_traffic_rates(self):

        for _ in range(4):

            self.insert_test_packet(
                packet_size=100
            )

        result = self.analyze()

        self.assertEqual(result["total_packets"], 4)
        self.assertEqual(result["total_bytes"], 400)

        self.assertEqual(
            result["average_packets_per_second"],
            0.2
        )

        self.assertEqual(
            result["average_bytes_per_second"],
            20.0
        )

        self.assertEqual(
            result["average_bits_per_second"],
            160.0
        )


    def test_individual_bucket_rates(self):

        for _ in range(2):

            self.insert_test_packet(
                packet_size=100
            )

        bucket = self.analyze()["time_buckets"][0]

        self.assertEqual(bucket["packets_per_second"], 0.4)
        self.assertEqual(bucket["bytes_per_second"], 40.0)
        self.assertEqual(bucket["bits_per_second"], 320.0)


    def test_average_packet_size(self):

        for size in [100, 101, 101]:

            self.insert_test_packet(
                packet_size=size
            )

        bucket = self.analyze()["time_buckets"][0]

        self.assertEqual(
            bucket["average_packet_size"],
            100.67
        )


    def test_nested_protocol_statistics(self):

        traffic = [
            ("TCP", 100),
            ("TCP", 200),
            ("UDP", 100),
            ("ARP", 100)
        ]

        for protocol, size in traffic:

            self.insert_test_packet(
                protocol=protocol,
                packet_size=size
            )

        bucket = self.analyze()["time_buckets"][0]

        protocols = {
            entry["protocol"]: entry
            for entry in bucket["protocol_distribution"]
        }

        self.assertEqual(
            [
                entry["protocol"]
                for entry in bucket["protocol_distribution"]
            ],
            ["TCP", "ARP", "UDP"]
        )

        self.assertEqual(
            protocols["TCP"]["packet_count"], 2
        )

        self.assertEqual(
            protocols["TCP"]["total_bytes"], 300
        )

        self.assertEqual(
            protocols["TCP"]["packet_percentage"], 50.0
        )

        self.assertEqual(
            protocols["TCP"]["byte_percentage"], 60.0
        )


    def test_separate_packet_and_byte_peaks(self):

        for _ in range(3):

            self.insert_test_packet(
                packet_size=60
            )

        self.insert_test_packet(
            timestamp="2026-12-20T12:00:06+00:00",
            packet_size=1200
        )

        result = self.analyze()

        self.assertEqual(
            result["peak_packet_bucket"]["packet_count"],
            3
        )

        self.assertEqual(
            result["peak_byte_bucket"]["total_bytes"],
            1200
        )

        self.assertNotEqual(
            result["peak_packet_bucket"]["bucket_start"],
            result["peak_byte_bucket"]["bucket_start"]
        )


    def test_deterministic_peak_ties(self):

        self.insert_test_packet(
            timestamp="2026-12-20T12:00:06+00:00",
            packet_size=100
        )

        self.insert_test_packet(
            timestamp="2026-12-20T12:00:01+00:00",
            packet_size=100
        )

        result = self.analyze()

        expected = (
            "2026-12-20T12:00:00.000000+00:00"
        )

        self.assertEqual(
            result["peak_packet_bucket"]["bucket_start"],
            expected
        )

        self.assertEqual(
            result["peak_byte_bucket"]["bucket_start"],
            expected
        )


    def test_zero_byte_traffic(self):

        self.insert_test_packet(
            packet_size=0
        )

        result = self.analyze()

        bucket = result["time_buckets"][0]

        self.assertEqual(result["total_packets"], 1)
        self.assertEqual(result["total_bytes"], 0)
        self.assertEqual(bucket["average_packet_size"], 0.0)
        self.assertEqual(bucket["bytes_per_second"], 0.0)
        self.assertEqual(bucket["bits_per_second"], 0.0)

        self.assertEqual(
            bucket["protocol_distribution"][0]["byte_percentage"],
            0.0
        )


    # 9. Integration and database safety


    def test_cross_module_consistency(self):

        for protocol, size in [
            ("TCP", 100),
            ("UDP", 80),
            ("ICMP", 98)
        ]:

            self.insert_test_packet(
                protocol=protocol,
                packet_size=size
            )

        result = self.analyze()

        statistics = get_traffic_statistics()

        self.assertEqual(
            result["total_packets"],
            statistics["total_packets"]
        )

        self.assertEqual(
            result["total_bytes"],
            statistics["total_bytes"]
        )

        self.assertEqual(
            sum(
                bucket["packet_count"]
                for bucket in result["time_buckets"]
            ),
            result["total_packets"]
        )

        self.assertEqual(
            sum(
                bucket["total_bytes"]
                for bucket in result["time_buckets"]
            ),
            result["total_bytes"]
        )


    def test_json_display(self):

        self.insert_test_packet()

        output = io.StringIO()

        with redirect_stdout(output):

            display_time_window_analysis(
                start_time=self.start_time,
                end_time=self.end_time,
                bucket_seconds=5
            )

        result = output.getvalue()

        self.assertIn(
            "Time-Window Analysis",
            result
        )

        json_start = result.index("{")

        json_end = result.rindex("}") + 1

        analysis = json.loads(
            result[json_start:json_end]
        )

        self.assertEqual(
            analysis,
            self.analyze()
        )


    def test_read_only_analysis(self):

        self.insert_test_packet()

        self.insert_test_packet(
            protocol="TCP",
            packet_size=100
        )

        records_before = db_manager.get_recent_packets()

        count_before = db_manager.get_packet_count()

        first_result = self.analyze()

        second_result = self.analyze()

        records_after = db_manager.get_recent_packets()

        count_after = db_manager.get_packet_count()

        self.assertEqual(records_before, records_after)
        self.assertEqual(count_before, count_after)
        self.assertEqual(first_result, second_result)


if __name__ == "__main__":

    unittest.main()