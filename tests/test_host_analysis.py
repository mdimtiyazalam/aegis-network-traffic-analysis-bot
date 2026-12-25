import io
import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import redirect_stdout
from ipaddress import ip_network

from database import db_manager
from analysis import host_analysis

from analysis.host_analysis import (
    is_host_address,
    get_host_analysis,
    display_host_analysis
)


class TestHostAnalysis(unittest.TestCase):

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
            self.database_directory / "test_hosts.db"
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
            host_analysis,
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
        timestamp="2026-12-20T10:00:00.000000+00:00"
    ):
        """Create predictable host traffic metadata."""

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
            packet_data["destination_port"] = 2222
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

        packet_data = self.create_packet(
            **kwargs
        )

        return db_manager.insert_packet(
            packet_data
        )


    def get_hosts(self):
        """Return host records indexed by IP address."""

        analysis = get_host_analysis()

        return {
            host["ip_address"]: host
            for host in analysis["host_distribution"]
        }


    # 3. Empty database testing

    def test_empty_database(self):
        """Verify analysis without stored traffic."""

        analysis = get_host_analysis()

        expected = {
            "unique_hosts": 0,
            "ipv4_hosts": 0,
            "ipv6_hosts": 0,
            "most_active_host": None,
            "host_distribution": []
        }

        self.assertEqual(
            analysis,
            expected
        )


    # 4. Single packet testing

    def test_single_packet(self):
        """Verify source and destination activity."""

        self.insert_test_packet()

        analysis = get_host_analysis()

        hosts = self.get_hosts()

        source = hosts["192.168.195.20"]

        destination = hosts["192.168.195.130"]

        self.assertEqual(
            analysis["unique_hosts"],
            2
        )

        self.assertEqual(
            source["packets_sent"],
            1
        )

        self.assertEqual(
            source["packets_received"],
            0
        )

        self.assertEqual(
            source["bytes_sent"],
            98
        )

        self.assertEqual(
            source["bytes_received"],
            0
        )

        self.assertEqual(
            destination["packets_sent"],
            0
        )

        self.assertEqual(
            destination["packets_received"],
            1
        )

        self.assertEqual(
            destination["bytes_received"],
            98
        )

        self.assertEqual(
            destination["bytes_sent"],
            0
        )

        self.assertEqual(
            source["total_packet_activity"],
            1
        )

        self.assertEqual(
            destination["total_byte_activity"],
            98
        )


    # 5. Bidirectional traffic testing

    def test_bidirectional_traffic(self):
        """Verify sending and receiving statistics."""

        self.insert_test_packet(
            source_ip="192.168.195.20",
            destination_ip="192.168.195.130",
            packet_size=100
        )

        self.insert_test_packet(
            source_ip="192.168.195.130",
            destination_ip="192.168.195.20",
            packet_size=60
        )

        hosts = self.get_hosts()

        kali = hosts["192.168.195.20"]

        ubuntu = hosts["192.168.195.130"]

        self.assertEqual(kali["packets_sent"], 1)
        self.assertEqual(kali["packets_received"], 1)
        self.assertEqual(kali["bytes_sent"], 100)
        self.assertEqual(kali["bytes_received"], 60)

        self.assertEqual(ubuntu["packets_sent"], 1)
        self.assertEqual(ubuntu["packets_received"], 1)
        self.assertEqual(ubuntu["bytes_sent"], 60)
        self.assertEqual(ubuntu["bytes_received"], 100)

        for host in hosts.values():

            self.assertEqual(
                host["total_packet_activity"],
                2
            )

            self.assertEqual(
                host["total_byte_activity"],
                160
            )


    # 6. Multiple host discovery

    def test_multiple_hosts(self):
        """Verify discovery of different IP addresses."""

        for destination in [
            "192.168.195.130",
            "192.168.195.30",
            "192.168.195.40"
        ]:

            self.insert_test_packet(
                destination_ip=destination
            )

        analysis = get_host_analysis()

        hosts = self.get_hosts()

        self.assertEqual(
            analysis["unique_hosts"],
            4
        )

        self.assertEqual(
            analysis["ipv4_hosts"],
            4
        )

        self.assertEqual(
            set(hosts),
            {
                "192.168.195.20",
                "192.168.195.130",
                "192.168.195.30",
                "192.168.195.40"
            }
        )


    # 7. Unique peer tracking

    def test_unique_peers(self):
        """Verify duplicate peers are counted only once."""

        for _ in range(5):

            self.insert_test_packet()

        self.insert_test_packet(
            destination_ip="192.168.195.30"
        )

        hosts = self.get_hosts()

        source = hosts["192.168.195.20"]

        self.assertEqual(
            source["unique_peers"],
            2
        )

        self.assertEqual(
            set(source["peers"]),
            {
                "192.168.195.130",
                "192.168.195.30"
            }
        )


    # 8. Protocol tracking

    def test_protocol_tracking(self):
        """Verify unique protocol tracking."""

        for protocol in [
            "TCP",
            "UDP",
            "ICMP",
            "ARP",
            "TCP"
        ]:

            self.insert_test_packet(
                protocol=protocol
            )

        hosts = self.get_hosts()

        for host in hosts.values():

            self.assertEqual(
                host["protocols"],
                ["ARP", "ICMP", "TCP", "UDP"]
            )


    # 9. Timestamp tracking

    def test_timestamp_tracking(self):
        """Verify earliest and latest host activity."""

        timestamps = [
            "2026-12-20T10:00:10.000000+00:00",
            "2026-12-20T10:00:00.000000+00:00",
            "2026-12-20T10:00:05.000000+00:00"
        ]

        self.insert_test_packet(
            timestamp=timestamps[0],
            protocol="TCP"
        )

        self.insert_test_packet(
            timestamp=timestamps[1],
            protocol="ICMP"
        )

        self.insert_test_packet(
            timestamp=timestamps[2],
            protocol="UDP"
        )

        hosts = self.get_hosts()

        for host in hosts.values():

            self.assertEqual(
                host["first_seen"],
                timestamps[1]
            )

            self.assertEqual(
                host["last_seen"],
                timestamps[0]
            )


    # 10. IPv4 validation

    def test_ipv4_validation(self):
        """Verify valid IPv4 host addresses."""

        addresses = [
            "192.168.195.20",
            "192.168.195.130",
            "10.0.0.10",
            "172.16.0.10",
            "8.8.8.8",
            "169.254.10.20"
        ]

        for address in addresses:

            with self.subTest(address=address):

                self.assertTrue(
                    is_host_address(address)
                )


    # 11. IPv6 validation

    def test_ipv6_validation(self):
        """Verify valid IPv6 addresses and host counts."""

        addresses = [
            "2001:db8::1",
            "fe80::1",
            "fd00::10"
        ]

        for address in addresses:

            with self.subTest(address=address):

                self.assertTrue(
                    is_host_address(address)
                )

        self.insert_test_packet(
            source_ip="2001:db8::1",
            destination_ip="2001:db8::2",
            protocol="IPv6"
        )

        analysis = get_host_analysis()

        self.assertEqual(
            analysis["unique_hosts"],
            2
        )

        self.assertEqual(
            analysis["ipv4_hosts"],
            0
        )

        self.assertEqual(
            analysis["ipv6_hosts"],
            2
        )


    # 12. IPv6 normalization

    def test_ipv6_normalization(self):
        """Verify equivalent IPv6 addresses are merged."""

        self.insert_test_packet(
            source_ip="2001:db8::1",
            destination_ip="2001:db8::2",
            protocol="IPv6"
        )

        self.insert_test_packet(
            source_ip="2001:0db8:0000:0000:0000:0000:0000:0001",
            destination_ip="2001:0db8:0:0:0:0:0:2",
            protocol="IPv6"
        )

        analysis = get_host_analysis()

        hosts = self.get_hosts()

        self.assertEqual(
            analysis["unique_hosts"],
            2
        )

        self.assertEqual(
            hosts["2001:db8::1"]["packets_sent"],
            2
        )

        self.assertEqual(
            hosts["2001:db8::2"]["packets_received"],
            2
        )

        self.assertEqual(
            hosts["2001:db8::1"]["unique_peers"],
            1
        )


    # 13. Multicast exclusion

    def test_multicast_exclusion(self):
        """Verify multicast groups are not individual hosts."""

        addresses = [
            "224.0.0.1",
            "224.0.0.251",
            "239.255.255.250",
            "ff02::1",
            "ff02::fb"
        ]

        for address in addresses:

            with self.subTest(address=address):

                self.assertFalse(
                    is_host_address(address)
                )

        self.insert_test_packet(
            destination_ip="224.0.0.251",
            protocol="UDP"
        )

        self.insert_test_packet(
            source_ip="fe80::1",
            destination_ip="ff02::1",
            protocol="IPv6"
        )

        hosts = self.get_hosts()

        self.assertEqual(
            set(hosts),
            {
                "192.168.195.20",
                "fe80::1"
            }
        )

        for host in hosts.values():

            self.assertEqual(
                host["packets_sent"],
                1
            )

            self.assertEqual(
                host["unique_peers"],
                0
            )


    # 14. Broadcast exclusion

    def test_broadcast_exclusion(self):
        """Verify broadcast and lab network exclusions."""

        addresses = [
            "255.255.255.255",
            "192.168.195.255",
            "192.168.195.0"
        ]

        for address in addresses:

            with self.subTest(address=address):

                self.assertFalse(
                    is_host_address(address)
                )

        self.insert_test_packet(
            destination_ip="255.255.255.255",
            protocol="UDP"
        )

        self.insert_test_packet(
            destination_ip="192.168.195.255",
            protocol="UDP"
        )

        hosts = self.get_hosts()

        self.assertEqual(
            set(hosts),
            {"192.168.195.20"}
        )

        self.assertEqual(
            hosts["192.168.195.20"]["packets_sent"],
            2
        )

        self.assertEqual(
            hosts["192.168.195.20"]["unique_peers"],
            0
        )


    # 15. Unspecified address exclusion

    def test_unspecified_address_exclusion(self):
        """Verify unspecified addresses are excluded."""

        for address in ["0.0.0.0", "::"]:

            with self.subTest(address=address):

                self.assertFalse(
                    is_host_address(address)
                )

        self.insert_test_packet(
            source_ip="0.0.0.0",
            destination_ip="192.168.195.130",
            protocol="ARP"
        )

        self.insert_test_packet(
            source_ip="::",
            destination_ip="ff02::1",
            protocol="IPv6"
        )

        hosts = self.get_hosts()

        self.assertEqual(
            set(hosts),
            {"192.168.195.130"}
        )

        self.assertEqual(
            hosts["192.168.195.130"]["packets_received"],
            1
        )

        self.assertEqual(
            hosts["192.168.195.130"]["unique_peers"],
            0
        )


    # 16. Invalid address handling

    def test_invalid_address_handling(self):
        """Verify malformed and missing addresses."""

        addresses = [
            None,
            "",
            "invalid-ip",
            "999.999.999.999",
            "192.168.195",
            "2001:::1"
        ]

        for address in addresses:

            with self.subTest(address=address):

                self.assertFalse(
                    is_host_address(address)
                )

        self.insert_test_packet(
            source_ip=None,
            destination_ip=None,
            protocol="OTHER"
        )

        self.insert_test_packet(
            source_ip="invalid-ip",
            destination_ip="192.168.195.130"
        )

        hosts = self.get_hosts()

        self.assertEqual(
            set(hosts),
            {"192.168.195.130"}
        )

        self.assertEqual(
            hosts["192.168.195.130"]["packets_received"],
            1
        )


    # 17. Loopback exclusion

    def test_loopback_exclusion(self):
        """Verify loopback addresses are excluded."""

        addresses = [
            "127.0.0.1",
            "127.0.0.2",
            "::1"
        ]

        for address in addresses:

            with self.subTest(address=address):

                self.assertFalse(
                    is_host_address(address)
                )

        self.insert_test_packet(
            source_ip="127.0.0.1",
            destination_ip="127.0.0.2"
        )

        self.insert_test_packet(
            source_ip="::1",
            destination_ip="::1",
            protocol="IPv6"
        )

        analysis = get_host_analysis()

        self.assertEqual(
            analysis["unique_hosts"],
            0
        )


    # 18. Self-directed traffic

    def test_self_directed_traffic(self):
        """Verify a host is not counted as its own peer."""

        self.insert_test_packet(
            source_ip="192.168.195.20",
            destination_ip="192.168.195.20",
            packet_size=100
        )

        hosts = self.get_hosts()

        host = hosts["192.168.195.20"]

        self.assertEqual(len(hosts), 1)

        self.assertEqual(host["packets_sent"], 1)

        self.assertEqual(host["packets_received"], 1)

        self.assertEqual(host["total_packet_activity"], 2)

        self.assertEqual(host["total_byte_activity"], 200)

        self.assertEqual(host["unique_peers"], 0)

        self.assertEqual(host["peers"], [])


    # 19. Most active host testing

    def test_most_active_host(self):
        """Verify ranking by combined packet activity."""

        for _ in range(3):

            self.insert_test_packet(
                source_ip="192.168.195.130",
                destination_ip="192.168.195.20"
            )

        self.insert_test_packet(
            source_ip="192.168.195.130",
            destination_ip="192.168.195.30"
        )

        analysis = get_host_analysis()

        self.assertEqual(
            analysis["most_active_host"],
            "192.168.195.130"
        )

        self.assertEqual(
            analysis["host_distribution"][0][
                "total_packet_activity"
            ],
            4
        )


    # 20. Numerical IP sorting

    def test_numerical_ip_sorting(self):
        """Verify numerical and IP-version tie-breaking."""

        self.insert_test_packet(
            source_ip="192.168.195.130",
            destination_ip="192.168.195.20"
        )

        self.insert_test_packet(
            source_ip="2001:db8::10",
            destination_ip="2001:db8::2",
            protocol="IPv6"
        )

        analysis = get_host_analysis()

        host_order = [
            host["ip_address"]
            for host in analysis["host_distribution"]
        ]

        self.assertEqual(
            host_order,
            [
                "192.168.195.20",
                "192.168.195.130",
                "2001:db8::2",
                "2001:db8::10"
            ]
        )

        self.assertEqual(
            analysis["most_active_host"],
            "192.168.195.20"
        )


    # 21. JSON display testing

    def test_json_display(self):
        """Verify terminal output contains valid JSON."""

        self.insert_test_packet()

        output = io.StringIO()

        with redirect_stdout(output):

            display_host_analysis()

        result = output.getvalue()

        self.assertIn(
            "Network Traffic Analysis Bot",
            result
        )

        self.assertIn(
            "Host Analysis",
            result
        )

        json_start = result.index("{")
        json_end = result.rindex("}") + 1

        json_data = result[json_start:json_end]

        analysis = json.loads(json_data)

        self.assertEqual(
            analysis,
            get_host_analysis()
        )


    # 22. Read-only analysis testing

    def test_read_only_analysis(self):
        """Verify analysis does not modify stored records."""

        self.insert_test_packet()

        self.insert_test_packet(
            protocol="TCP",
            packet_size=60
        )

        records_before = (
            db_manager.get_recent_packets()
        )

        count_before = (
            db_manager.get_packet_count()
        )

        first_result = get_host_analysis()

        second_result = get_host_analysis()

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