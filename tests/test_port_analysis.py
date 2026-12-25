import io
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import redirect_stdout, closing

from database import db_manager

from config.settings import HONEYPOT_PORT

from analysis.port_analysis import (
    is_valid_port,
    get_port_category,
    get_service_name,
    get_port_distribution,
    get_port_analysis
)


class TestPortAnalysis(unittest.TestCase):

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
            self.database_directory / "test_ports.db"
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
        protocol="TCP",
        source_port=45000,
        destination_port=8080,
        packet_size=100,
        source_ip="192.168.195.20",
        destination_ip="192.168.195.130"
    ):
        """Create predictable packet metadata."""

        return {
            "timestamp": "2026-12-20T10:00:00.000000+00:00",
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol,
            "source_port": source_port,
            "destination_port": destination_port,
            "packet_size": packet_size,
            "tcp_flags": "S" if protocol == "TCP" else None,
            "icmp_type": 8 if protocol == "ICMP" else None,
            "icmp_code": 0 if protocol == "ICMP" else None
        }


    def insert_test_packet(self, **kwargs):
        """Insert synthetic packet metadata."""

        packet_data = self.create_packet(**kwargs)

        return db_manager.insert_packet(packet_data)


    def get_distribution(self, direction="destination"):
        """Return statistics indexed by protocol and port."""

        analysis = get_port_analysis()

        return {
            (entry["protocol"], entry["port"]): entry
            for entry in analysis[
                f"{direction}_port_distribution"
            ]
        }


    # Test 1. Valid port numbers

    def test_valid_ports(self):

        ports = [
            0, 1, 22, 53, 443,
            1023, 1024, 49151,
            49152, 65535
        ]

        for port in ports:

            with self.subTest(port=port):

                self.assertTrue(
                    is_valid_port(port)
                )


    # Test 2. Invalid port numbers

    def test_invalid_ports(self):

        ports = [
            -1, 65536, None,
            "80", 80.5, True,
            False, [], {}
        ]

        for port in ports:

            with self.subTest(port=port):

                self.assertFalse(
                    is_valid_port(port)
                )


    # Test 3. Port category boundaries

    def test_port_categories(self):

        categories = {
            -1: "Invalid",
            0: "Reserved",
            1: "System",
            1023: "System",
            1024: "User",
            49151: "User",
            49152: "Dynamic/Private",
            65535: "Dynamic/Private",
            65536: "Invalid"
        }

        for port, expected in categories.items():

            with self.subTest(port=port):

                self.assertEqual(
                    get_port_category(port),
                    expected
                )


    # Test 4. Common service mapping

    def test_common_services(self):

        services = {
            ("TCP", 22): "SSH",
            ("TCP", 80): "HTTP",
            ("TCP", 443): "HTTPS",
            ("UDP", 53): "DNS",
            ("TCP", 445): "SMB",
            ("TCP", 3306): "MySQL",
            ("UDP", 123): "NTP",
            ("TCP", 8080): "Alternative HTTP"
        }

        for (protocol, port), expected in services.items():

            with self.subTest(
                protocol=protocol,
                port=port
            ):

                self.assertEqual(
                    get_service_name(protocol, port),
                    expected
                )


    # Test 5. TCP and UDP differentiation

    def test_transport_service_differentiation(self):

        self.assertEqual(
            get_service_name("TCP", 443),
            "HTTPS"
        )

        self.assertEqual(
            get_service_name("UDP", 443),
            "QUIC / HTTP3"
        )

        self.assertEqual(
            get_service_name("TCP", 53),
            "DNS"
        )

        self.assertEqual(
            get_service_name("UDP", 53),
            "DNS"
        )


    # Test 6. ARGUS honeypot mapping

    def test_honeypot_service(self):

        self.assertEqual(
            get_service_name("TCP", HONEYPOT_PORT),
            "ARGUS SSH Honeypot (Lab)"
        )

        self.assertEqual(
            get_service_name("UDP", HONEYPOT_PORT),
            "Unknown"
        )


    # Test 7. Unknown and reserved services

    def test_unknown_services(self):

        cases = [
            ("TCP", 53000, "Unknown"),
            ("UDP", 9999, "Unknown"),
            ("TCP", 65536, "Unknown"),
            ("TCP", None, "Unknown"),
            ("ICMP", 80, "Unknown"),
            ("TCP", 0, "Reserved")
        ]

        for protocol, port, expected in cases:

            with self.subTest(
                protocol=protocol,
                port=port
            ):

                self.assertEqual(
                    get_service_name(protocol, port),
                    expected
                )


    # Test 8. Empty database

    def test_empty_database(self):

        expected = {
            "total_packets": 0,
            "tcp_packets": 0,
            "udp_packets": 0,
            "packets_with_ports": 0,
            "packets_with_source_port": 0,
            "packets_with_destination_port": 0,
            "unique_source_ports": 0,
            "unique_destination_ports": 0,
            "unique_source_protocol_ports": 0,
            "unique_destination_protocol_ports": 0,
            "most_active_source_port": None,
            "most_active_destination_port": None,
            "source_port_distribution": [],
            "destination_port_distribution": []
        }

        self.assertEqual(
            get_port_analysis(),
            expected
        )


    # Test 9. Non-transport protocol exclusion

    def test_non_transport_protocol_exclusion(self):

        for protocol in ["ICMP", "ARP", "IPv6", "OTHER"]:

            self.insert_test_packet(
                protocol=protocol,
                source_port=None,
                destination_port=None
            )

        # Deliberately insert inconsistent metadata
        # to verify protocol-based exclusion.

        self.insert_test_packet(
            protocol="ICMP",
            source_port=12345,
            destination_port=80
        )

        analysis = get_port_analysis()

        self.assertEqual(
            analysis["total_packets"], 5
        )

        self.assertEqual(
            analysis["packets_with_ports"], 0
        )

        self.assertEqual(
            analysis["source_port_distribution"], []
        )

        self.assertEqual(
            analysis["destination_port_distribution"], []
        )


    # Test 10. Single TCP packet

    def test_single_tcp_packet(self):

        self.insert_test_packet(
            protocol="TCP",
            source_port=45000,
            destination_port=8080,
            packet_size=100
        )

        analysis = get_port_analysis()

        self.assertEqual(
            analysis["total_packets"], 1
        )

        self.assertEqual(
            analysis["tcp_packets"], 1
        )

        self.assertEqual(
            analysis["udp_packets"], 0
        )

        distribution = self.get_distribution()

        expected = {
            "protocol": "TCP",
            "port": 8080,
            "packet_count": 1,
            "total_bytes": 100,
            "average_packet_size": 100.0,
            "unique_peer_ips": 1,
            "service": "Alternative HTTP",
            "category": "User",
            "packet_percentage": 100.0,
            "byte_percentage": 100.0
        }

        self.assertEqual(
            distribution[("TCP", 8080)],
            expected
        )


    # Test 11. Single UDP packet

    def test_single_udp_packet(self):

        self.insert_test_packet(
            protocol="UDP",
            source_port=53000,
            destination_port=53,
            packet_size=80
        )

        analysis = get_port_analysis()

        self.assertEqual(
            analysis["tcp_packets"], 0
        )

        self.assertEqual(
            analysis["udp_packets"], 1
        )

        distribution = self.get_distribution()

        entry = distribution[("UDP", 53)]

        self.assertEqual(entry["service"], "DNS")
        self.assertEqual(entry["category"], "System")
        self.assertEqual(entry["packet_count"], 1)
        self.assertEqual(entry["total_bytes"], 80)
        self.assertEqual(entry["packet_percentage"], 100.0)


    # Test 12. Mixed protocol analysis

    def test_mixed_protocol_analysis(self):

        for _ in range(3):

            self.insert_test_packet(protocol="TCP")

        for _ in range(2):

            self.insert_test_packet(
                protocol="UDP",
                destination_port=53
            )

        self.insert_test_packet(
            protocol="ICMP",
            source_port=None,
            destination_port=None
        )

        analysis = get_port_analysis()

        self.assertEqual(
            analysis["total_packets"], 6
        )

        self.assertEqual(
            analysis["tcp_packets"], 3
        )

        self.assertEqual(
            analysis["udp_packets"], 2
        )

        self.assertEqual(
            analysis["packets_with_ports"], 5
        )


    # Test 13. Unique numerical port counting

    def test_unique_numerical_ports(self):

        self.insert_test_packet(
            protocol="TCP",
            source_port=53000,
            destination_port=53
        )

        self.insert_test_packet(
            protocol="UDP",
            source_port=53000,
            destination_port=53
        )

        analysis = get_port_analysis()

        self.assertEqual(
            analysis["unique_source_ports"], 1
        )

        self.assertEqual(
            analysis["unique_destination_ports"], 1
        )


    # Test 14. Unique protocol-port combinations

    def test_unique_protocol_ports(self):

        for protocol in ["TCP", "UDP"]:

            for port in [53, 443]:

                self.insert_test_packet(
                    protocol=protocol,
                    source_port=53000,
                    destination_port=port
                )

        analysis = get_port_analysis()

        self.assertEqual(
            analysis["unique_source_protocol_ports"], 2
        )

        self.assertEqual(
            analysis["unique_destination_protocol_ports"], 4
        )

        self.assertEqual(
            analysis["unique_destination_ports"], 2
        )


    # Test 15. Source port distribution

    def test_source_port_distribution(self):

        self.insert_test_packet(
            source_port=45000,
            packet_size=100
        )

        self.insert_test_packet(
            source_port=45000,
            packet_size=200
        )

        self.insert_test_packet(
            source_port=45001,
            packet_size=80
        )

        distribution = self.get_distribution("source")

        self.assertEqual(
            distribution[("TCP", 45000)]["packet_count"],
            2
        )

        self.assertEqual(
            distribution[("TCP", 45000)]["total_bytes"],
            300
        )

        self.assertEqual(
            distribution[("TCP", 45001)]["packet_count"],
            1
        )


    # Test 16. Destination port distribution

    def test_destination_port_distribution(self):

        self.insert_test_packet(
            destination_port=80,
            packet_size=100
        )

        self.insert_test_packet(
            destination_port=80,
            packet_size=200
        )

        self.insert_test_packet(
            destination_port=443,
            packet_size=150
        )

        distribution = self.get_distribution()

        self.assertEqual(
            distribution[("TCP", 80)]["packet_count"],
            2
        )

        self.assertEqual(
            distribution[("TCP", 80)]["total_bytes"],
            300
        )

        self.assertEqual(
            distribution[("TCP", 443)]["total_bytes"],
            150
        )


    # Test 17. Packet percentage calculations

    def test_packet_percentages(self):

        for _ in range(3):

            self.insert_test_packet(
                destination_port=80
            )

        self.insert_test_packet(
            destination_port=443
        )

        self.insert_test_packet(
            protocol="ICMP",
            source_port=None,
            destination_port=None
        )

        distribution = self.get_distribution()

        self.assertEqual(
            distribution[("TCP", 80)]["packet_percentage"],
            75.0
        )

        self.assertEqual(
            distribution[("TCP", 443)]["packet_percentage"],
            25.0
        )


    # Test 18. Byte percentage calculations

    def test_byte_percentages(self):

        self.insert_test_packet(
            destination_port=80,
            packet_size=300
        )

        self.insert_test_packet(
            destination_port=443,
            packet_size=100
        )

        distribution = self.get_distribution()

        self.assertEqual(
            distribution[("TCP", 80)]["byte_percentage"],
            75.0
        )

        self.assertEqual(
            distribution[("TCP", 443)]["byte_percentage"],
            25.0
        )

        self.assertEqual(
            distribution[("TCP", 80)]["packet_percentage"],
            50.0
        )


    # Test 19. Average packet size and rounding

    def test_average_packet_size(self):

        for size in [100, 101, 101]:

            self.insert_test_packet(
                destination_port=80,
                packet_size=size
            )

        distribution = self.get_distribution()

        self.assertEqual(
            distribution[("TCP", 80)]["average_packet_size"],
            100.67
        )


    # Test 20. Unique peer IP counting

    def test_unique_peer_ips(self):

        sources = [
            "192.168.195.20",
            "192.168.195.20",
            "192.168.195.30",
            "192.168.195.40",
            None
        ]

        for source in sources:

            self.insert_test_packet(
                source_ip=source,
                destination_port=80
            )

        self.insert_test_packet(
            source_ip="192.168.195.20",
            destination_ip="192.168.195.131",
            destination_port=80
        )

        destination_distribution = (
            self.get_distribution("destination")
        )

        source_distribution = (
            self.get_distribution("source")
        )

        self.assertEqual(
            destination_distribution[
                ("TCP", 80)
            ]["unique_peer_ips"],
            3
        )

        self.assertEqual(
            source_distribution[
                ("TCP", 45000)
            ]["unique_peer_ips"],
            2
        )


    # Test 21. Most active port identification

    def test_most_active_ports(self):

        for _ in range(3):

            self.insert_test_packet(
                source_port=45000,
                destination_port=80,
                packet_size=60
            )

        self.insert_test_packet(
            source_port=45001,
            destination_port=443,
            packet_size=1500
        )

        analysis = get_port_analysis()

        self.assertEqual(
            analysis["most_active_source_port"]["port"],
            45000
        )

        self.assertEqual(
            analysis["most_active_destination_port"]["port"],
            80
        )

        self.assertEqual(
            analysis["most_active_destination_port"]["packet_count"],
            3
        )


    # Test 22. Deterministic sorting

    def test_deterministic_sorting(self):

        traffic = [
            ("UDP", 53),
            ("TCP", 443),
            ("TCP", 80),
            ("UDP", 9999),
            ("UDP", 9999)
        ]

        for protocol, port in traffic:

            self.insert_test_packet(
                protocol=protocol,
                destination_port=port
            )

        analysis = get_port_analysis()

        order = [
            (entry["protocol"], entry["port"])
            for entry in analysis[
                "destination_port_distribution"
            ]
        ]

        self.assertEqual(
            order,
            [
                ("UDP", 9999),
                ("TCP", 80),
                ("TCP", 443),
                ("UDP", 53)
            ]
        )

        # Reject unsupported distribution directions.

        with closing(db_manager.get_connection()) as connection:

            with self.assertRaises(ValueError):

                get_port_distribution(
                    connection,
                    "invalid"
                )


    # Test 23. Zero-byte traffic

    def test_zero_byte_traffic(self):

        self.insert_test_packet(
            destination_port=80,
            packet_size=0
        )

        self.insert_test_packet(
            destination_port=443,
            packet_size=0
        )

        distribution = self.get_distribution()

        for entry in distribution.values():

            self.assertEqual(
                entry["total_bytes"], 0
            )

            self.assertEqual(
                entry["average_packet_size"], 0.0
            )

            self.assertEqual(
                entry["byte_percentage"], 0.0
            )

            self.assertEqual(
                entry["packet_percentage"], 50.0
            )


    # Test 24. Missing port metadata

    def test_missing_port_metadata(self):

        self.insert_test_packet(
            source_port=None,
            destination_port=80
        )

        self.insert_test_packet(
            protocol="UDP",
            source_port=53000,
            destination_port=None
        )

        self.insert_test_packet(
            source_port=None,
            destination_port=None
        )

        self.insert_test_packet(
            source_port=0,
            destination_port=0
        )

        analysis = get_port_analysis()

        self.assertEqual(
            analysis["total_packets"], 4
        )

        self.assertEqual(
            analysis["tcp_packets"], 3
        )

        self.assertEqual(
            analysis["udp_packets"], 1
        )

        self.assertEqual(
            analysis["packets_with_ports"], 3
        )

        self.assertEqual(
            analysis["packets_with_source_port"], 2
        )

        self.assertEqual(
            analysis["packets_with_destination_port"], 2
        )

        source_distribution = (
            self.get_distribution("source")
        )

        destination_distribution = (
            self.get_distribution("destination")
        )

        self.assertEqual(
            set(source_distribution),
            {("UDP", 53000), ("TCP", 0)}
        )

        self.assertEqual(
            set(destination_distribution),
            {("TCP", 80), ("TCP", 0)}
        )

        self.assertEqual(
            destination_distribution[
                ("TCP", 0)
            ]["category"],
            "Reserved"
        )


    # Test 25. Read-only database behaviour

    def test_read_only_analysis(self):

        self.insert_test_packet(
            protocol="TCP",
            destination_port=8080
        )

        self.insert_test_packet(
            protocol="UDP",
            destination_port=9999
        )

        records_before = (
            db_manager.get_recent_packets()
        )

        count_before = (
            db_manager.get_packet_count()
        )

        first_result = get_port_analysis()

        second_result = get_port_analysis()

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

        with closing(db_manager.get_connection()) as connection:

            integrity = connection.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0]

        self.assertEqual(
            integrity,
            "ok"
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)