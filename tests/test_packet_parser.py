import json
import unittest

from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, ARP

from analysis.packet_parser import parse_packet


# Synthetic MAC addresses for controlled testing
SOURCE_MAC = "02:00:00:00:00:01"
DESTINATION_MAC = "02:00:00:00:00:02"


class TestPacketParser(unittest.TestCase):

    def create_ethernet(self):
        """Create an Ethernet layer with fixed MAC addresses."""

        return Ether(
            src=SOURCE_MAC,
            dst=DESTINATION_MAC
        )

    def test_tcp_packet(self):
        packet = (
            self.create_ethernet()
            / IP(src="192.168.195.20", dst="192.168.195.130")
            / TCP(sport=45000, dport=22, flags="S")
        )

        result = parse_packet(packet)

        self.assertEqual(result["protocol"], "TCP")
        self.assertEqual(result["source_ip"], "192.168.195.20")
        self.assertEqual(result["destination_ip"], "192.168.195.130")
        self.assertEqual(result["source_port"], 45000)
        self.assertEqual(result["destination_port"], 22)
        self.assertEqual(result["tcp_flags"], "S")

    def test_udp_packet(self):
        packet = (
            self.create_ethernet()
            / IP(src="192.168.195.20", dst="192.168.195.130")
            / UDP(sport=53000, dport=53)
        )

        result = parse_packet(packet)

        self.assertEqual(result["protocol"], "UDP")
        self.assertEqual(result["source_port"], 53000)
        self.assertEqual(result["destination_port"], 53)
        self.assertIsNone(result["tcp_flags"])

    def test_icmp_packet(self):
        packet = (
            self.create_ethernet()
            / IP(src="192.168.195.20", dst="192.168.195.130")
            / ICMP(type=8, code=0)
        )

        result = parse_packet(packet)

        self.assertEqual(result["protocol"], "ICMP")
        self.assertEqual(result["icmp_type"], 8)
        self.assertEqual(result["icmp_code"], 0)
        self.assertIsNone(result["source_port"])
        self.assertIsNone(result["destination_port"])

    def test_arp_packet(self):
        packet = self.create_ethernet() / ARP(
            hwsrc=SOURCE_MAC,
            hwdst=DESTINATION_MAC,
            psrc="192.168.195.20",
            pdst="192.168.195.130"
        )

        result = parse_packet(packet)

        self.assertEqual(result["protocol"], "ARP")
        self.assertEqual(result["source_ip"], "192.168.195.20")
        self.assertEqual(result["destination_ip"], "192.168.195.130")

    def test_ipv6_packet(self):
        packet = (
            self.create_ethernet()
            / IPv6(src="2001:db8::1", dst="2001:db8::2")
            / TCP(sport=45000, dport=443, flags="S")
        )

        result = parse_packet(packet)

        self.assertEqual(result["protocol"], "TCP")
        self.assertEqual(result["source_ip"], "2001:db8::1")
        self.assertEqual(result["destination_ip"], "2001:db8::2")
        self.assertEqual(result["destination_port"], 443)

    def test_packet_metadata(self):
        packet = (
            self.create_ethernet()
            / IP(src="192.168.195.20", dst="192.168.195.130")
            / TCP(sport=45000, dport=22)
        )

        result = parse_packet(packet)

        self.assertEqual(result["packet_size"], len(packet))
        self.assertTrue(result["timestamp"].endswith("+00:00"))

        # Verify JSON compatibility
        json.dumps(result)


if __name__ == "__main__":
    unittest.main(verbosity=2)