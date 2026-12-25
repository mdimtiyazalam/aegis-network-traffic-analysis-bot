import io
import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import redirect_stdout
from ipaddress import ip_address, ip_network

from database import db_manager
from analysis import traffic_direction

from analysis.traffic_direction import (
    parse_ip_address,
    is_special_address,
    classify_traffic_direction,
    get_traffic_direction_analysis,
    display_traffic_direction_analysis
)

from analysis.traffic_statistics import (
    get_traffic_statistics
)


class TestTrafficDirection(unittest.TestCase):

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
            self.database_directory
            / "test_traffic_direction.db"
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

        self.network_patch = patch.object(
            traffic_direction,
            "LOCAL_NETWORK",
            ip_network("192.168.195.0/24")
        )

        self.network_patch.start()

        self.addCleanup(
            self.network_patch.stop
        )

        with redirect_stdout(io.StringIO()):

            db_manager.initialize_database()


    # 2. Synthetic packet metadata

    def create_packet(
        self,
        source_ip="192.168.195.20",
        destination_ip="192.168.195.130",
        protocol="ICMP",
        packet_size=98,
        timestamp="2026-12-21T08:00:00.000000+00:00"
    ):
        """Create predictable packet metadata."""

        packet_data = {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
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
        """Insert synthetic packet metadata."""

        return db_manager.insert_packet(
            self.create_packet(**kwargs)
        )


    def get_directions(self):
        """Return direction records indexed by name."""

        analysis = get_traffic_direction_analysis()

        return {
            entry["direction"]: entry
            for entry in analysis["direction_distribution"]
        }


    # 3. Valid IPv4 parsing

    def test_valid_ipv4_parsing(self):

        addresses = [
            "192.168.195.20",
            "192.168.195.130",
            "10.0.0.10",
            "8.8.8.8",
            "255.255.255.255"
        ]

        for address in addresses:

            with self.subTest(address=address):

                result = parse_ip_address(address)

                self.assertEqual(
                    result,
                    ip_address(address)
                )

                self.assertEqual(result.version, 4)


    # 4. Valid IPv6 parsing

    def test_valid_ipv6_parsing(self):

        addresses = [
            "2001:db8::1",
            "fe80::1",
            "ff02::1",
            "::",
            "::1"
        ]

        for address in addresses:

            with self.subTest(address=address):

                result = parse_ip_address(address)

                self.assertEqual(
                    result,
                    ip_address(address)
                )

                self.assertEqual(result.version, 6)


    # 5. Invalid address parsing

    def test_invalid_address_parsing(self):

        addresses = [
            None,
            "",
            " ",
            "invalid-ip",
            "192.168.195.999",
            "192.168.195",
            "2001:::1",
            "192.168.195.0/24",
            12345,
            True,
            [],
            {}
        ]

        for address in addresses:

            with self.subTest(address=address):

                self.assertIsNone(
                    parse_ip_address(address)
                )

                self.assertEqual(
                    classify_traffic_direction(
                        address,
                        "192.168.195.130"
                    ),
                    "Unknown"
                )

                self.assertEqual(
                    classify_traffic_direction(
                        "192.168.195.20",
                        address
                    ),
                    "Unknown"
                )


    # 6. Internal traffic

    def test_internal_classification(self):

        pairs = [
            ("192.168.195.20", "192.168.195.130"),
            ("192.168.195.130", "192.168.195.20"),
            ("192.168.195.1", "192.168.195.254"),
            ("192.168.195.20", "192.168.195.20")
        ]

        for source, destination in pairs:

            with self.subTest(
                source=source,
                destination=destination
            ):

                self.assertEqual(
                    classify_traffic_direction(
                        source,
                        destination
                    ),
                    "Internal"
                )


    # 7. Inbound traffic

    def test_inbound_classification(self):

        self.assertEqual(
            classify_traffic_direction(
                "8.8.8.8",
                "192.168.195.130"
            ),
            "Inbound"
        )


    # 8. Outbound traffic

    def test_outbound_classification(self):

        self.assertEqual(
            classify_traffic_direction(
                "192.168.195.130",
                "8.8.8.8"
            ),
            "Outbound"
        )


    # 9. External traffic

    def test_external_classification(self):

        self.assertEqual(
            classify_traffic_direction(
                "8.8.8.8",
                "1.1.1.1"
            ),
            "External"
        )


    # 10. Private addresses outside the monitored subnet

    def test_external_private_addresses(self):

        cases = [
            (
                "10.0.0.10",
                "192.168.195.130",
                "Inbound"
            ),
            (
                "192.168.195.20",
                "172.16.0.10",
                "Outbound"
            ),
            (
                "10.0.0.10",
                "192.168.1.10",
                "External"
            ),
            (
                "192.168.58.143",
                "192.168.195.130",
                "Inbound"
            )
        ]

        for source, destination, expected in cases:

            with self.subTest(
                source=source,
                destination=destination
            ):

                self.assertEqual(
                    classify_traffic_direction(
                        source,
                        destination
                    ),
                    expected
                )


    # 11. Broadcast classification

    def test_broadcast_classification(self):

        addresses = [
            "192.168.195.255",
            "255.255.255.255"
        ]

        for address in addresses:

            with self.subTest(address=address):

                self.assertTrue(
                    is_special_address(
                        ip_address(address)
                    )
                )

                self.assertEqual(
                    classify_traffic_direction(
                        "192.168.195.20",
                        address
                    ),
                    "Special"
                )


    # 12. Network address classification

    def test_network_address_classification(self):

        self.assertTrue(
            is_special_address(
                ip_address("192.168.195.0")
            )
        )

        self.assertEqual(
            classify_traffic_direction(
                "192.168.195.0",
                "192.168.195.130"
            ),
            "Special"
        )

        self.assertFalse(
            is_special_address(
                ip_address("192.168.195.1")
            )
        )

        self.assertFalse(
            is_special_address(
                ip_address("192.168.195.254")
            )
        )


    # 13. Multicast classification

    def test_multicast_classification(self):

        addresses = [
            "224.0.0.1",
            "224.0.0.251",
            "239.255.195.100",
            "239.255.255.250"
        ]

        for address in addresses:

            with self.subTest(address=address):

                self.assertTrue(
                    is_special_address(
                        ip_address(address)
                    )
                )

                self.assertEqual(
                    classify_traffic_direction(
                        "192.168.195.20",
                        address
                    ),
                    "Special"
                )


    # 14. Loopback classification

    def test_loopback_classification(self):

        cases = [
            ("127.0.0.1", "192.168.195.130"),
            ("192.168.195.20", "127.0.0.2"),
            ("::1", "::1")
        ]

        for source, destination in cases:

            with self.subTest(
                source=source,
                destination=destination
            ):

                self.assertEqual(
                    classify_traffic_direction(
                        source,
                        destination
                    ),
                    "Special"
                )


    # 15. Unspecified address classification

    def test_unspecified_classification(self):

        cases = [
            ("0.0.0.0", "192.168.195.130"),
            ("192.168.195.20", "0.0.0.0"),
            ("::", "ff02::1")
        ]

        for source, destination in cases:

            with self.subTest(
                source=source,
                destination=destination
            ):

                self.assertEqual(
                    classify_traffic_direction(
                        source,
                        destination
                    ),
                    "Special"
                )


    # 16. Link-local classification

    def test_link_local_classification(self):

        cases = [
            ("169.254.1.10", "192.168.195.130"),
            ("192.168.195.20", "169.254.10.20"),
            ("fe80::1", "fe80::2")
        ]

        for source, destination in cases:

            with self.subTest(
                source=source,
                destination=destination
            ):

                self.assertEqual(
                    classify_traffic_direction(
                        source,
                        destination
                    ),
                    "Special"
                )


    # 17. Special IPv6 traffic

    def test_ipv6_special_classification(self):

        cases = [
            ("fe80::1", "ff02::1"),
            ("2001:db8::1", "ff02::fb"),
            ("::", "::1")
        ]

        for source, destination in cases:

            with self.subTest(
                source=source,
                destination=destination
            ):

                self.assertEqual(
                    classify_traffic_direction(
                        source,
                        destination
                    ),
                    "Special"
                )


    # 18. IPv6 without a configured monitored subnet

    def test_ipv6_unconfigured_network(self):

        cases = [
            ("2001:db8::1", "2001:db8::2"),
            ("fd00::1", "fd00::2")
        ]

        for source, destination in cases:

            with self.subTest(
                source=source,
                destination=destination
            ):

                self.assertEqual(
                    classify_traffic_direction(
                        source,
                        destination
                    ),
                    "Unknown"
                )


    # 19. Mixed IP versions

    def test_mixed_ip_versions(self):

        cases = [
            ("192.168.195.20", "2001:db8::1"),
            ("2001:db8::1", "192.168.195.130"),
            ("192.168.195.20", "ff02::1")
        ]

        for source, destination in cases:

            with self.subTest(
                source=source,
                destination=destination
            ):

                self.assertEqual(
                    classify_traffic_direction(
                        source,
                        destination
                    ),
                    "Unknown"
                )


    # 20. Empty database

    def test_empty_database(self):

        analysis = get_traffic_direction_analysis()

        self.assertEqual(
            analysis["monitored_network"],
            "192.168.195.0/24"
        )

        self.assertEqual(analysis["total_packets"], 0)
        self.assertEqual(analysis["total_bytes"], 0)
        self.assertEqual(analysis["active_directions"], 0)

        self.assertIsNone(
            analysis["dominant_direction"]
        )

        self.assertEqual(
            len(analysis["direction_distribution"]),
            6
        )

        for entry in analysis["direction_distribution"]:

            self.assertEqual(entry["packet_count"], 0)
            self.assertEqual(entry["total_bytes"], 0)
            self.assertEqual(entry["average_packet_size"], 0.0)
            self.assertEqual(entry["packet_percentage"], 0.0)
            self.assertEqual(entry["byte_percentage"], 0.0)
            self.assertEqual(entry["protocol_distribution"], [])


    # 21. Single direction analysis

    def test_single_direction_analysis(self):

        self.insert_test_packet()

        analysis = get_traffic_direction_analysis()

        directions = self.get_directions()

        internal = directions["Internal"]

        self.assertEqual(analysis["total_packets"], 1)
        self.assertEqual(analysis["total_bytes"], 98)
        self.assertEqual(analysis["active_directions"], 1)

        self.assertEqual(
            analysis["dominant_direction"],
            "Internal"
        )

        self.assertEqual(internal["packet_count"], 1)
        self.assertEqual(internal["total_bytes"], 98)
        self.assertEqual(internal["average_packet_size"], 98.0)
        self.assertEqual(internal["packet_percentage"], 100.0)
        self.assertEqual(internal["byte_percentage"], 100.0)


    # 22. Mixed direction analysis

    def test_mixed_direction_analysis(self):

        traffic = [
            (
                "192.168.195.20",
                "192.168.195.130",
                "ICMP",
                98
            ),
            (
                "8.8.8.8",
                "192.168.195.130",
                "TCP",
                100
            ),
            (
                "192.168.195.20",
                "8.8.8.8",
                "TCP",
                120
            ),
            (
                "8.8.8.8",
                "1.1.1.1",
                "UDP",
                80
            ),
            (
                "192.168.195.20",
                "239.255.195.100",
                "UDP",
                73
            ),
            (
                None,
                "192.168.195.130",
                "OTHER",
                60
            )
        ]

        for source, destination, protocol, size in traffic:

            self.insert_test_packet(
                source_ip=source,
                destination_ip=destination,
                protocol=protocol,
                packet_size=size
            )

        analysis = get_traffic_direction_analysis()

        directions = self.get_directions()

        expected = {
            "Internal": 98,
            "Inbound": 100,
            "Outbound": 120,
            "External": 80,
            "Special": 73,
            "Unknown": 60
        }

        self.assertEqual(analysis["total_packets"], 6)
        self.assertEqual(analysis["total_bytes"], 531)
        self.assertEqual(analysis["active_directions"], 6)

        self.assertEqual(
            set(directions),
            set(expected)
        )

        for direction, size in expected.items():

            with self.subTest(direction=direction):

                self.assertEqual(
                    directions[direction]["packet_count"],
                    1
                )

                self.assertEqual(
                    directions[direction]["total_bytes"],
                    size
                )


    # 23. Packet percentages

    def test_packet_percentages(self):

        for _ in range(2):

            self.insert_test_packet()

        self.insert_test_packet(
            destination_ip="8.8.8.8"
        )

        directions = self.get_directions()

        self.assertEqual(
            directions["Internal"]["packet_percentage"],
            66.67
        )

        self.assertEqual(
            directions["Outbound"]["packet_percentage"],
            33.33
        )

        self.assertEqual(
            directions["Inbound"]["packet_percentage"],
            0.0
        )


    # 24. Byte percentages

    def test_byte_percentages(self):

        self.insert_test_packet(
            packet_size=100
        )

        self.insert_test_packet(
            destination_ip="8.8.8.8",
            packet_size=300
        )

        directions = self.get_directions()

        self.assertEqual(
            directions["Internal"]["byte_percentage"],
            25.0
        )

        self.assertEqual(
            directions["Outbound"]["byte_percentage"],
            75.0
        )

        self.assertEqual(
            directions["External"]["byte_percentage"],
            0.0
        )


    # 25. Average packet size

    def test_average_packet_size(self):

        for size in [100, 101, 101]:

            self.insert_test_packet(
                packet_size=size
            )

        directions = self.get_directions()

        internal = directions["Internal"]

        self.assertEqual(internal["packet_count"], 3)
        self.assertEqual(internal["total_bytes"], 302)

        self.assertEqual(
            internal["average_packet_size"],
            100.67
        )


    # 26. Nested protocol distribution

    def test_nested_protocol_distribution(self):

        self.insert_test_packet(
            protocol="TCP",
            packet_size=100
        )

        self.insert_test_packet(
            protocol="TCP",
            destination_ip="192.168.195.30",
            packet_size=200
        )

        self.insert_test_packet(
            protocol="UDP",
            packet_size=100
        )

        self.insert_test_packet(
            protocol="ARP",
            packet_size=40
        )

        self.insert_test_packet(
            protocol="TCP",
            destination_ip="8.8.8.8",
            packet_size=500
        )

        directions = self.get_directions()

        internal = directions["Internal"]

        self.assertEqual(internal["packet_count"], 4)
        self.assertEqual(internal["total_bytes"], 440)

        protocol_order = [
            entry["protocol"]
            for entry in internal["protocol_distribution"]
        ]

        self.assertEqual(
            protocol_order,
            ["TCP", "ARP", "UDP"]
        )

        protocols = {
            entry["protocol"]: entry
            for entry in internal["protocol_distribution"]
        }

        self.assertEqual(protocols["TCP"]["packet_count"], 2)
        self.assertEqual(protocols["TCP"]["total_bytes"], 300)
        self.assertEqual(protocols["TCP"]["packet_percentage"], 50.0)
        self.assertEqual(protocols["TCP"]["byte_percentage"], 68.18)

        self.assertEqual(protocols["UDP"]["packet_count"], 1)
        self.assertEqual(protocols["UDP"]["packet_percentage"], 25.0)
        self.assertEqual(protocols["UDP"]["byte_percentage"], 22.73)

        self.assertEqual(protocols["ARP"]["packet_count"], 1)
        self.assertEqual(protocols["ARP"]["byte_percentage"], 9.09)

        outbound = directions["Outbound"]

        self.assertEqual(
            outbound["protocol_distribution"][0]["packet_percentage"],
            100.0
        )


    # 27. Dominant traffic direction

    def test_dominant_direction(self):

        for _ in range(3):

            self.insert_test_packet(
                packet_size=60
            )

        self.insert_test_packet(
            destination_ip="8.8.8.8",
            packet_size=1000
        )

        analysis = get_traffic_direction_analysis()

        self.assertEqual(
            analysis["dominant_direction"],
            "Internal"
        )

        self.assertEqual(
            analysis["direction_distribution"][0]["packet_count"],
            3
        )


    # 28. Deterministic sorting

    def test_deterministic_sorting(self):

        self.insert_test_packet(
            destination_ip="8.8.8.8"
        )

        self.insert_test_packet()

        self.insert_test_packet(
            source_ip="8.8.8.8"
        )

        analysis = get_traffic_direction_analysis()

        direction_order = [
            entry["direction"]
            for entry in analysis["direction_distribution"]
        ]

        self.assertEqual(
            direction_order,
            [
                "Inbound",
                "Internal",
                "Outbound",
                "External",
                "Special",
                "Unknown"
            ]
        )

        self.assertEqual(
            analysis["dominant_direction"],
            "Inbound"
        )


    # 29. Zero-byte traffic

    def test_zero_byte_traffic(self):

        self.insert_test_packet(
            packet_size=0
        )

        self.insert_test_packet(
            destination_ip="8.8.8.8",
            packet_size=0
        )

        analysis = get_traffic_direction_analysis()

        directions = self.get_directions()

        self.assertEqual(analysis["total_packets"], 2)
        self.assertEqual(analysis["total_bytes"], 0)

        for direction in ["Internal", "Outbound"]:

            record = directions[direction]

            self.assertEqual(record["packet_count"], 1)
            self.assertEqual(record["average_packet_size"], 0.0)
            self.assertEqual(record["packet_percentage"], 50.0)
            self.assertEqual(record["byte_percentage"], 0.0)

            self.assertEqual(
                record["protocol_distribution"][0]["byte_percentage"],
                0.0
            )


    # 30. Cross-module consistency

    def test_cross_module_consistency(self):

        self.insert_test_packet(
            packet_size=98
        )

        self.insert_test_packet(
            protocol="TCP",
            destination_ip="8.8.8.8",
            packet_size=100
        )

        self.insert_test_packet(
            protocol="UDP",
            destination_ip="239.255.195.100",
            packet_size=73
        )

        self.insert_test_packet(
            source_ip=None,
            protocol="OTHER",
            packet_size=60
        )

        analysis = get_traffic_direction_analysis()

        statistics = get_traffic_statistics()

        self.assertEqual(analysis["total_packets"], 4)
        self.assertEqual(analysis["total_bytes"], 331)

        self.assertEqual(
            analysis["total_packets"],
            statistics["total_packets"]
        )

        self.assertEqual(
            analysis["total_bytes"],
            statistics["total_bytes"]
        )

        self.assertEqual(
            sum(
                entry["packet_count"]
                for entry in analysis["direction_distribution"]
            ),
            analysis["total_packets"]
        )

        self.assertEqual(
            sum(
                entry["total_bytes"]
                for entry in analysis["direction_distribution"]
            ),
            analysis["total_bytes"]
        )


    # 31. JSON display verification

    def test_json_display(self):

        self.insert_test_packet()

        output = io.StringIO()

        with redirect_stdout(output):

            display_traffic_direction_analysis()

        result = output.getvalue()

        self.assertIn(
            "Network Traffic Analysis Bot",
            result
        )

        self.assertIn(
            "Traffic Direction Analysis",
            result
        )

        json_start = result.index("{")

        json_end = result.rindex("}") + 1

        json_data = result[json_start:json_end]

        analysis = json.loads(json_data)

        self.assertEqual(
            analysis,
            get_traffic_direction_analysis()
        )


    # 32. Read-only analysis verification

    def test_read_only_analysis(self):

        self.insert_test_packet()

        self.insert_test_packet(
            protocol="UDP",
            destination_ip="239.255.195.100",
            packet_size=73
        )

        records_before = db_manager.get_recent_packets()

        count_before = db_manager.get_packet_count()

        first_result = get_traffic_direction_analysis()

        second_result = get_traffic_direction_analysis()

        records_after = db_manager.get_recent_packets()

        count_after = db_manager.get_packet_count()

        self.assertEqual(records_before, records_after)

        self.assertEqual(count_before, count_after)

        self.assertEqual(first_result, second_result)


if __name__ == "__main__":

    unittest.main(verbosity=2)