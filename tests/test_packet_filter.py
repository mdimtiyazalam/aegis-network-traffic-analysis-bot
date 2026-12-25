import unittest

from unittest.mock import patch

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP

from capture.packet_filter import (
    is_management_ssh,
    should_capture_packet
)

from config.settings import (
    MANAGEMENT_HOST_IP,
    MONITORING_SERVER_IP,
    TESTING_HOST_IP,
    MANAGEMENT_SSH_PORT,
    HONEYPOT_PORT
)


class TestPacketFilter(unittest.TestCase):

    # 1. Incoming management SSH

    def test_incoming_management_ssh(self):

        packet = IP(
            src=MANAGEMENT_HOST_IP,
            dst=MONITORING_SERVER_IP
        ) / TCP(
            sport=45000,
            dport=MANAGEMENT_SSH_PORT
        )

        self.assertTrue(is_management_ssh(packet))
        self.assertFalse(should_capture_packet(packet))


    # 2. Outgoing management SSH

    def test_outgoing_management_ssh(self):

        packet = IP(
            src=MONITORING_SERVER_IP,
            dst=MANAGEMENT_HOST_IP
        ) / TCP(
            sport=MANAGEMENT_SSH_PORT,
            dport=45000
        )

        self.assertTrue(is_management_ssh(packet))
        self.assertFalse(should_capture_packet(packet))


    # 3. SSH traffic from Kali Linux

    def test_kali_ssh_traffic(self):

        packet = IP(
            src=TESTING_HOST_IP,
            dst=MONITORING_SERVER_IP
        ) / TCP(
            sport=45000,
            dport=MANAGEMENT_SSH_PORT
        )

        self.assertFalse(is_management_ssh(packet))
        self.assertTrue(should_capture_packet(packet))


    # 4. ARGUS honeypot traffic

    def test_honeypot_traffic(self):

        packet = IP(
            src=TESTING_HOST_IP,
            dst=MONITORING_SERVER_IP
        ) / TCP(
            sport=45000,
            dport=HONEYPOT_PORT
        )

        self.assertTrue(should_capture_packet(packet))


    # 5. Non-SSH management host traffic

    def test_management_host_http(self):

        packet = IP(
            src=MANAGEMENT_HOST_IP,
            dst=MONITORING_SERVER_IP
        ) / TCP(
            sport=45000,
            dport=80
        )

        self.assertTrue(should_capture_packet(packet))


    # 6. ICMP traffic

    def test_icmp_traffic(self):

        packet = IP(
            src=TESTING_HOST_IP,
            dst=MONITORING_SERVER_IP
        ) / ICMP()

        self.assertTrue(should_capture_packet(packet))


    # 7. UDP traffic

    def test_udp_traffic(self):

        packet = IP(
            src=MANAGEMENT_HOST_IP,
            dst=MONITORING_SERVER_IP
        ) / UDP(
            sport=45000,
            dport=22
        )

        self.assertTrue(should_capture_packet(packet))


    # 8. ARP traffic

    def test_arp_traffic(self):

        packet = ARP(
            psrc=TESTING_HOST_IP,
            pdst=MONITORING_SERVER_IP,
            hwsrc="02:00:00:00:00:20",
            hwdst="00:00:00:00:00:00"
        )

        self.assertTrue(should_capture_packet(packet))


    # 9. IPv6 traffic

    def test_ipv6_traffic(self):

        packet = IPv6(
            src="2001:db8::1",
            dst="2001:db8::2"
        ) / TCP(
            sport=45000,
            dport=22
        )

        self.assertTrue(should_capture_packet(packet))


    # 10. Management SSH exclusion disabled

    def test_filter_disabled(self):

        packet = IP(
            src=MANAGEMENT_HOST_IP,
            dst=MONITORING_SERVER_IP
        ) / TCP(
            sport=45000,
            dport=MANAGEMENT_SSH_PORT
        )

        with patch(
            "capture.packet_filter.EXCLUDE_MANAGEMENT_SSH",
            False
        ):
            self.assertTrue(should_capture_packet(packet))


if __name__ == "__main__":
    unittest.main()