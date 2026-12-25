import unittest
from copy import deepcopy

from analysis.flow_analysis import (
    is_valid_flow_port,
    create_endpoint,
    endpoint_sort_key,
    get_packet_endpoints,
    create_flow_key,
    get_packet_orientation
)


# Controlled network endpoints

SOURCE_IP = "192.168.195.20"

DESTINATION_IP = "192.168.195.130"

SOURCE_PORT = 45000

DESTINATION_PORT = 8080


# Shared synthetic packet helper

def create_test_packet(**overrides):
    """Create controlled packet metadata for flow testing."""

    packet = {
        "id": 1,
        "timestamp": "2026-12-21T08:00:00+00:00",
        "source_ip": SOURCE_IP,
        "destination_ip": DESTINATION_IP,
        "protocol": "TCP",
        "source_port": SOURCE_PORT,
        "destination_port": DESTINATION_PORT,
        "packet_size": 100,
        "tcp_flags": "S",
        "icmp_type": None,
        "icmp_code": None
    }

    packet.update(overrides)

    return packet


# 1. Endpoint validation and flow identification

class TestFlowIdentification(unittest.TestCase):

    # Port validation

    def test_valid_ports(self):

        for port in (0, 1, 22, 443, 8080, 65535):

            with self.subTest(port=port):

                self.assertTrue(
                    is_valid_flow_port(port)
                )

    def test_invalid_port_ranges(self):

        for port in (-1, -100, 65536, 100000):

            with self.subTest(port=port):

                self.assertFalse(
                    is_valid_flow_port(port)
                )

    def test_invalid_port_types(self):

        for port in (None, "80", 80.5, True, False):

            with self.subTest(port=port):

                self.assertFalse(
                    is_valid_flow_port(port)
                )

    # Endpoint creation

    def test_ipv4_endpoint(self):

        self.assertEqual(
            create_endpoint(SOURCE_IP, SOURCE_PORT),
            (SOURCE_IP, SOURCE_PORT)
        )

    def test_ipv6_endpoint_normalization(self):

        self.assertEqual(
            create_endpoint(
                "2001:0DB8:0000:0000:0000:0000:0000:0001",
                443
            ),
            ("2001:db8::1", 443)
        )

    def test_portless_endpoint(self):

        self.assertEqual(
            create_endpoint(SOURCE_IP),
            (SOURCE_IP, None)
        )

    def test_invalid_endpoint_address(self):

        for address in (
            None,
            "",
            "invalid-ip",
            "999.168.195.20"
        ):

            with self.subTest(address=address):

                self.assertIsNone(
                    create_endpoint(address, 443)
                )

    def test_invalid_endpoint_port(self):

        for port in (-1, 65536, "443", True):

            with self.subTest(port=port):

                self.assertIsNone(
                    create_endpoint(SOURCE_IP, port)
                )

    # Endpoint sorting

    def test_numerical_ip_ordering(self):

        endpoints = [
            ("192.168.195.100", 80),
            ("192.168.195.2", 80)
        ]

        result = sorted(
            endpoints,
            key=endpoint_sort_key
        )

        self.assertEqual(
            result[0],
            ("192.168.195.2", 80)
        )

    def test_same_ip_port_ordering(self):

        endpoints = [
            (SOURCE_IP, 8080),
            (SOURCE_IP, 443),
            (SOURCE_IP, 22)
        ]

        result = sorted(
            endpoints,
            key=endpoint_sort_key
        )

        self.assertEqual(
            result,
            [
                (SOURCE_IP, 22),
                (SOURCE_IP, 443),
                (SOURCE_IP, 8080)
            ]
        )

    def test_portless_endpoint_ordering(self):

        endpoints = [
            (SOURCE_IP, 0),
            (SOURCE_IP, None)
        ]

        result = sorted(
            endpoints,
            key=endpoint_sort_key
        )

        self.assertEqual(
            result[0],
            (SOURCE_IP, None)
        )

    # Packet endpoint extraction

    def test_tcp_packet_endpoints(self):

        packet = create_test_packet()

        self.assertEqual(
            get_packet_endpoints(packet),
            (
                (SOURCE_IP, SOURCE_PORT),
                (DESTINATION_IP, DESTINATION_PORT)
            )
        )

    def test_udp_packet_endpoints(self):

        packet = create_test_packet(
            protocol="UDP",
            destination_port=9999,
            tcp_flags=None
        )

        self.assertEqual(
            get_packet_endpoints(packet),
            (
                (SOURCE_IP, SOURCE_PORT),
                (DESTINATION_IP, 9999)
            )
        )

    def test_icmp_packet_endpoints(self):

        packet = create_test_packet(
            protocol="ICMP",
            source_port=None,
            destination_port=None,
            tcp_flags=None
        )

        self.assertEqual(
            get_packet_endpoints(packet),
            (
                (SOURCE_IP, None),
                (DESTINATION_IP, None)
            )
        )

    def test_ipv4_fallback_endpoints(self):

        packet = create_test_packet(
            protocol="IPv4"
        )

        self.assertEqual(
            get_packet_endpoints(packet),
            (
                (SOURCE_IP, None),
                (DESTINATION_IP, None)
            )
        )

    def test_ipv6_fallback_endpoints(self):

        packet = create_test_packet(
            protocol="IPv6",
            source_ip="2001:db8::1",
            destination_ip="2001:db8::2"
        )

        self.assertEqual(
            get_packet_endpoints(packet),
            (
                ("2001:db8::1", None),
                ("2001:db8::2", None)
            )
        )

    def test_ipv6_tcp_endpoints(self):

        packet = create_test_packet(
            source_ip="2001:db8::1",
            destination_ip="2001:db8::2",
            destination_port=443
        )

        self.assertEqual(
            get_packet_endpoints(packet),
            (
                ("2001:db8::1", SOURCE_PORT),
                ("2001:db8::2", 443)
            )
        )

    def test_unsupported_protocols(self):

        for protocol in ("ARP", "OTHER", "UNKNOWN"):

            with self.subTest(protocol=protocol):

                packet = create_test_packet(
                    protocol=protocol
                )

                self.assertIsNone(
                    get_packet_endpoints(packet)
                )

    def test_invalid_packet_addresses(self):

        for field in ("source_ip", "destination_ip"):

            with self.subTest(field=field):

                packet = create_test_packet(
                    **{field: "invalid-ip"}
                )

                self.assertIsNone(
                    get_packet_endpoints(packet)
                )

    def test_mixed_ip_versions(self):

        packet = create_test_packet(
            destination_ip="2001:db8::1"
        )

        self.assertIsNone(
            get_packet_endpoints(packet)
        )

    def test_protocol_ip_version_mismatch(self):

        cases = (
            {
                "protocol": "IPv6"
            },
            {
                "protocol": "IPv4",
                "source_ip": "2001:db8::1",
                "destination_ip": "2001:db8::2"
            },
            {
                "protocol": "ICMP",
                "source_ip": "2001:db8::1",
                "destination_ip": "2001:db8::2"
            }
        )

        for overrides in cases:

            with self.subTest(overrides=overrides):

                packet = create_test_packet(
                    **overrides
                )

                self.assertIsNone(
                    get_packet_endpoints(packet)
                )

    def test_invalid_transport_ports(self):

        for protocol in ("TCP", "UDP"):

            for field in (
                "source_port",
                "destination_port"
            ):

                for port in (None, -1, 65536, True):

                    with self.subTest(
                        protocol=protocol,
                        field=field,
                        port=port
                    ):

                        packet = create_test_packet(
                            protocol=protocol,
                            **{field: port}
                        )

                        self.assertIsNone(
                            get_packet_endpoints(packet)
                        )

    # Canonical flow keys

    def test_canonical_flow_key(self):

        packet = create_test_packet()

        self.assertEqual(
            create_flow_key(packet),
            (
                "TCP",
                (SOURCE_IP, SOURCE_PORT),
                (DESTINATION_IP, DESTINATION_PORT)
            )
        )

    def test_bidirectional_flow_key(self):

        forward = create_test_packet()

        reverse = create_test_packet(
            source_ip=DESTINATION_IP,
            destination_ip=SOURCE_IP,
            source_port=DESTINATION_PORT,
            destination_port=SOURCE_PORT
        )

        self.assertEqual(
            create_flow_key(forward),
            create_flow_key(reverse)
        )

    def test_different_source_ports_separate_flows(self):

        first = create_test_packet(
            source_port=45000
        )

        second = create_test_packet(
            source_port=45001
        )

        self.assertNotEqual(
            create_flow_key(first),
            create_flow_key(second)
        )

    def test_different_destination_ports_separate_flows(self):

        first = create_test_packet(
            destination_port=8080
        )

        second = create_test_packet(
            destination_port=443
        )

        self.assertNotEqual(
            create_flow_key(first),
            create_flow_key(second)
        )

    def test_different_protocols_separate_flows(self):

        tcp = create_test_packet(
            protocol="TCP"
        )

        udp = create_test_packet(
            protocol="UDP"
        )

        self.assertNotEqual(
            create_flow_key(tcp),
            create_flow_key(udp)
        )

    def test_ipv6_flow_key_normalization(self):

        first = create_test_packet(
            source_ip="2001:0db8:0:0:0:0:0:1",
            destination_ip="2001:db8::2"
        )

        second = create_test_packet(
            source_ip="2001:db8::1",
            destination_ip="2001:db8::2"
        )

        self.assertEqual(
            create_flow_key(first),
            create_flow_key(second)
        )

    def test_invalid_packet_flow_key(self):

        packet = create_test_packet(
            protocol="ARP"
        )

        self.assertIsNone(
            create_flow_key(packet)
        )

    # Packet orientation

    def test_forward_packet_orientation(self):

        packet = create_test_packet()

        self.assertEqual(
            get_packet_orientation(
                packet,
                (SOURCE_IP, SOURCE_PORT),
                (DESTINATION_IP, DESTINATION_PORT)
            ),
            "Forward"
        )

    def test_reverse_packet_orientation(self):

        packet = create_test_packet(
            source_ip=DESTINATION_IP,
            destination_ip=SOURCE_IP,
            source_port=DESTINATION_PORT,
            destination_port=SOURCE_PORT
        )

        self.assertEqual(
            get_packet_orientation(
                packet,
                (SOURCE_IP, SOURCE_PORT),
                (DESTINATION_IP, DESTINATION_PORT)
            ),
            "Reverse"
        )

    def test_unrelated_packet_orientation(self):

        packet = create_test_packet(
            source_port=45001
        )

        self.assertIsNone(
            get_packet_orientation(
                packet,
                (SOURCE_IP, SOURCE_PORT),
                (DESTINATION_IP, DESTINATION_PORT)
            )
        )

    def test_invalid_packet_orientation(self):

        packet = create_test_packet(
            protocol="ARP"
        )

        self.assertIsNone(
            get_packet_orientation(
                packet,
                (SOURCE_IP, SOURCE_PORT),
                (DESTINATION_IP, DESTINATION_PORT)
            )
        )

    def test_identical_endpoint_orientation(self):

        packet = create_test_packet(
            source_ip=SOURCE_IP,
            destination_ip=SOURCE_IP,
            source_port=SOURCE_PORT,
            destination_port=SOURCE_PORT
        )

        endpoint = (SOURCE_IP, SOURCE_PORT)

        self.assertEqual(
            get_packet_orientation(
                packet,
                endpoint,
                endpoint
            ),
            "Forward"
        )





# 2. Flow record creation and packet aggregation

from analysis.flow_analysis import (
    generate_flow_id,
    create_flow_record,
    is_valid_packet_size,
    validate_flow_packet,
    update_flow_record
)

from config.settings import (
    FLOW_IDLE_TIMEOUTS,
    FLOW_ACTIVE_TIMEOUT
)


class TestFlowAggregation(unittest.TestCase):

    def setUp(self):

        self.packet = create_test_packet()

        self.flow = create_flow_record(
            self.packet
        )

    def create_reverse_packet(self, **overrides):

        packet = create_test_packet(
            id=2,
            timestamp="2026-12-21T08:00:01+00:00",
            source_ip=DESTINATION_IP,
            destination_ip=SOURCE_IP,
            source_port=DESTINATION_PORT,
            destination_port=SOURCE_PORT,
            packet_size=150,
            tcp_flags="SA"
        )

        packet.update(overrides)

        return packet

    def assert_update_rejected(self, packet):

        original_flow = deepcopy(self.flow)

        with self.assertRaises(ValueError):

            update_flow_record(
                self.flow,
                packet
            )

        self.assertEqual(
            self.flow,
            original_flow
        )

    # Flow identity

    def test_flow_id_format(self):

        self.assertRegex(
            self.flow["flow_id"],
            r"^[0-9a-f]{64}$"
        )

    def test_deterministic_flow_id(self):

        second_flow = create_flow_record(
            self.packet
        )

        self.assertEqual(
            self.flow["flow_id"],
            second_flow["flow_id"]
        )

    def test_flow_id_timestamp_difference(self):

        second_flow = create_flow_record(
            create_test_packet(
                timestamp="2026-12-21T08:00:01+00:00"
            )
        )

        self.assertNotEqual(
            self.flow["flow_id"],
            second_flow["flow_id"]
        )

    def test_flow_id_packet_id_difference(self):

        second_flow = create_flow_record(
            create_test_packet(id=2)
        )

        self.assertNotEqual(
            self.flow["flow_id"],
            second_flow["flow_id"]
        )

    def test_flow_id_key_difference(self):

        second_flow = create_flow_record(
            create_test_packet(
                source_port=45001
            )
        )

        self.assertNotEqual(
            self.flow["flow_id"],
            second_flow["flow_id"]
        )

    def test_flow_id_timezone_normalization(self):

        second_flow = create_flow_record(
            create_test_packet(
                timestamp="2026-12-21T13:30:00+05:30"
            )
        )

        self.assertEqual(
            self.flow["flow_id"],
            second_flow["flow_id"]
        )

    def test_invalid_flow_id_parameters(self):

        with self.assertRaises(ValueError):

            generate_flow_id(
                None,
                self.packet["timestamp"],
                1
            )

        for packet_id in (0, -1, True, "1", None):

            with self.subTest(packet_id=packet_id):

                with self.assertRaises(ValueError):

                    generate_flow_id(
                        self.flow["flow_key"],
                        self.packet["timestamp"],
                        packet_id
                    )

    # Flow initialization

    def test_initial_flow_identity(self):

        self.assertEqual(
            self.flow["flow_key"],
            create_flow_key(self.packet)
        )

        self.assertEqual(
            self.flow["protocol"],
            "TCP"
        )

        self.assertEqual(
            self.flow["first_packet_id"],
            1
        )

        self.assertEqual(
            self.flow["last_packet_id"],
            1
        )

    def test_initial_flow_endpoints(self):

        self.assertEqual(
            self.flow["forward_source"],
            (SOURCE_IP, SOURCE_PORT)
        )

        self.assertEqual(
            self.flow["forward_destination"],
            (DESTINATION_IP, DESTINATION_PORT)
        )

        self.assertEqual(
            self.flow["ip_version"],
            4
        )

    def test_initial_flow_counters(self):

        fields = (
            "packet_count",
            "forward_packets",
            "reverse_packets",
            "total_bytes",
            "forward_bytes",
            "reverse_bytes",
            "duration_seconds",
            "average_packet_size",
            "packets_per_second",
            "bytes_per_second",
            "bits_per_second"
        )

        for field in fields:

            with self.subTest(field=field):

                self.assertEqual(
                    self.flow[field],
                    0
                )

        self.assertIsNone(
            self.flow["minimum_packet_size"]
        )

        self.assertIsNone(
            self.flow["maximum_packet_size"]
        )

    def test_initial_flow_lifecycle(self):

        self.assertEqual(
            self.flow["state"],
            "Active"
        )

        self.assertIsNone(
            self.flow["closed_at"]
        )

        self.assertIsNone(
            self.flow["expiration_reason"]
        )

        self.assertEqual(
            self.flow["idle_timeout_seconds"],
            FLOW_IDLE_TIMEOUTS["TCP"]
        )

        self.assertEqual(
            self.flow["active_timeout_seconds"],
            FLOW_ACTIVE_TIMEOUT
        )

    def test_initial_tcp_counters_independent(self):

        self.flow["tcp_flag_counts"]["SYN"] = 10

        self.assertEqual(
            self.flow["forward_tcp_flag_counts"]["SYN"],
            0
        )

        self.assertEqual(
            self.flow["reverse_tcp_flag_counts"]["SYN"],
            0
        )

        second_flow = create_flow_record(
            self.packet
        )

        self.assertEqual(
            second_flow["tcp_flag_counts"]["SYN"],
            0
        )

    def test_non_tcp_initialization(self):

        for protocol in ("UDP", "ICMP", "IPv4", "IPv6"):

            with self.subTest(protocol=protocol):

                packet = create_test_packet(
                    protocol=protocol,
                    tcp_flags=None
                )

                if protocol == "IPv6":

                    packet.update({
                        "source_ip": "2001:db8::1",
                        "destination_ip": "2001:db8::2"
                    })

                flow = create_flow_record(packet)

                self.assertIsNone(
                    flow["tcp_flag_counts"]
                )

                self.assertIsNone(
                    flow["forward_tcp_flag_counts"]
                )

                self.assertIsNone(
                    flow["reverse_tcp_flag_counts"]
                )

                self.assertEqual(
                    flow["idle_timeout_seconds"],
                    FLOW_IDLE_TIMEOUTS[protocol]
                )

    def test_invalid_flow_initialization(self):

        cases = (
            {"protocol": "ARP"},
            {"source_ip": "invalid-ip"},
            {"source_port": -1},
            {"id": 0},
            {"timestamp": "invalid-timestamp"}
        )

        for overrides in cases:

            with self.subTest(overrides=overrides):

                with self.assertRaises(ValueError):

                    create_flow_record(
                        create_test_packet(**overrides)
                    )

    # Packet size validation

    def test_valid_packet_sizes(self):

        for size in (0, 1, 60, 1500, 9000):

            with self.subTest(size=size):

                self.assertTrue(
                    is_valid_packet_size(size)
                )

    def test_invalid_packet_sizes(self):

        for size in (-1, -100, None, "100", 10.5, True):

            with self.subTest(size=size):

                self.assertFalse(
                    is_valid_packet_size(size)
                )

    # Packet aggregation

    def test_first_packet_validation(self):

        result = validate_flow_packet(
            self.flow,
            self.packet
        )

        self.assertEqual(
            result["packet_id"],
            1
        )

        self.assertEqual(
            result["packet_size"],
            100
        )

        self.assertEqual(
            result["orientation"],
            "Forward"
        )

        self.assertEqual(
            self.flow["packet_count"],
            0
        )

    def test_first_packet_aggregation(self):

        result = update_flow_record(
            self.flow,
            self.packet
        )

        self.assertIs(result, self.flow)

        self.assertEqual(
            self.flow["packet_count"],
            1
        )

        self.assertEqual(
            self.flow["forward_packets"],
            1
        )

        self.assertEqual(
            self.flow["reverse_packets"],
            0
        )

        self.assertEqual(
            self.flow["total_bytes"],
            100
        )

        self.assertEqual(
            self.flow["minimum_packet_size"],
            100
        )

        self.assertEqual(
            self.flow["maximum_packet_size"],
            100
        )

    def test_reverse_packet_aggregation(self):

        update_flow_record(
            self.flow,
            self.packet
        )

        update_flow_record(
            self.flow,
            self.create_reverse_packet()
        )

        self.assertEqual(
            self.flow["packet_count"],
            2
        )

        self.assertEqual(
            self.flow["forward_packets"],
            1
        )

        self.assertEqual(
            self.flow["reverse_packets"],
            1
        )

        self.assertEqual(
            self.flow["forward_bytes"],
            100
        )

        self.assertEqual(
            self.flow["reverse_bytes"],
            150
        )

        self.assertEqual(
            self.flow["total_bytes"],
            250
        )

    def test_multiple_packet_aggregation(self):

        packets = [
            create_test_packet(
                packet_size=60
            ),
            self.create_reverse_packet(
                packet_size=60
            ),
            create_test_packet(
                id=3,
                timestamp="2026-12-21T08:00:02+00:00",
                packet_size=200,
                tcp_flags="PA"
            ),
            self.create_reverse_packet(
                id=4,
                timestamp="2026-12-21T08:00:03+00:00",
                packet_size=300,
                tcp_flags="PA"
            )
        ]

        flow = create_flow_record(packets[0])

        for packet in packets:

            update_flow_record(flow, packet)

        expected = {
            "packet_count": 4,
            "forward_packets": 2,
            "reverse_packets": 2,
            "total_bytes": 620,
            "forward_bytes": 260,
            "reverse_bytes": 360,
            "minimum_packet_size": 60,
            "maximum_packet_size": 300,
            "average_packet_size": 155.0,
            "first_packet_id": 1,
            "last_packet_id": 4
        }

        for field, value in expected.items():

            with self.subTest(field=field):

                self.assertEqual(
                    flow[field],
                    value
                )

    def test_zero_size_packet_aggregation(self):

        packet = create_test_packet(
            packet_size=0
        )

        update_flow_record(
            self.flow,
            packet
        )

        self.assertEqual(
            self.flow["packet_count"],
            1
        )

        self.assertEqual(
            self.flow["total_bytes"],
            0
        )

        self.assertEqual(
            self.flow["minimum_packet_size"],
            0
        )

        self.assertEqual(
            self.flow["maximum_packet_size"],
            0
        )

    def test_equal_timestamp_valid_ordering(self):

        update_flow_record(
            self.flow,
            self.packet
        )

        second_packet = create_test_packet(
            id=2,
            tcp_flags="A"
        )

        update_flow_record(
            self.flow,
            second_packet
        )

        self.assertEqual(
            self.flow["packet_count"],
            2
        )

        self.assertEqual(
            self.flow["last_packet_id"],
            2
        )

        self.assertEqual(
            self.flow["duration_seconds"],
            0.0
        )

    # Invalid updates must not modify the flow

    def test_reject_unrelated_packet(self):

        self.assert_update_rejected(
            create_test_packet(
                source_port=45001
            )
        )

    def test_reject_invalid_packet_id(self):

        for packet_id in (0, -1, True, "1"):

            with self.subTest(packet_id=packet_id):

                self.assert_update_rejected(
                    create_test_packet(
                        id=packet_id
                    )
                )

    def test_reject_invalid_packet_size(self):

        self.assert_update_rejected(
            create_test_packet(
                packet_size=-1
            )
        )

    def test_reject_invalid_packet_timestamp(self):

        self.assert_update_rejected(
            create_test_packet(
                timestamp="invalid-timestamp"
            )
        )

    def test_reject_out_of_order_packet(self):

        update_flow_record(
            self.flow,
            self.packet
        )

        self.assert_update_rejected(
            create_test_packet(
                id=2,
                timestamp="2026-12-21T07:59:59+00:00"
            )
        )

    def test_reject_duplicate_packet(self):

        update_flow_record(
            self.flow,
            self.packet
        )

        self.assert_update_rejected(
            self.packet
        )

    def test_reject_first_packet_mismatch(self):

        self.assert_update_rejected(
            create_test_packet(id=2)
        )

        self.assert_update_rejected(
            create_test_packet(
                timestamp="2026-12-21T08:00:01+00:00"
            )
        )

    def test_reject_invalid_tcp_flags(self):

        self.assert_update_rejected(
            create_test_packet(
                tcp_flags=123
            )
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)