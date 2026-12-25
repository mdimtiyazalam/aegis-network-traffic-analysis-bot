"""Offline checks of AEGIS per-host decisions. No sockets or database writes."""
import unittest
from datetime import datetime, timezone, timedelta
from detection.anomaly_detection import DetectionThresholds, detect_host


class AegisRuleBoundaries(unittest.TestCase):
    def check(self, expected=None, severity="Medium", seconds=10, **values):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        window = dict(window_start=start.isoformat(),
                      window_end=(start + timedelta(seconds=seconds)).isoformat(),
                      window_duration_seconds=seconds)
        host = dict(ip_address="192.0.2.1", scope="Internal", tcp_syn_targets=[],
                    tcp_syn_packets=0, tcp_rst_packets=0, sent_packets=0,
                    received_packets=0, flow_count=0, unidirectional_flows=0)
        host.update(values)
        for side in ("sent", "received"):
            host.setdefault(side+"_bytes", host[side+"_packets"]*100)
        result = detect_host(window, host, DetectionThresholds())
        self.assertEqual([a["rule_id"] for a in result], [expected] if expected else [])
        if expected:
            self.assertEqual(result[0]["severity"], severity)
            self.assertEqual(result[0]["host"], host["ip_address"])
            self.assertTrue(result[0]["evidence"])
            return result[0]["evidence"]

    def test_quiet_and_normal(self):
        self.check()
        self.check(sent_packets=10, received_packets=10, flow_count=1)

    def test_vertical_distinct_ports(self):
        targets = [dict(ip_address="198.51.100.2", port=i) for i in range(1,21)]
        self.check(tcp_syn_targets=targets[:19]+targets[:1], tcp_syn_packets=20, sent_packets=20)
        e = self.check("TCP_VERTICAL_SCAN", tcp_syn_targets=targets, tcp_syn_packets=20, sent_packets=20)
        self.assertEqual(e["unique_ports"], 20)

    def test_horizontal_distinct_hosts(self):
        targets = [dict(ip_address=f"198.51.100.{i}", port=443) for i in range(1,11)]
        self.check(tcp_syn_targets=targets[:9]+targets[:1], tcp_syn_packets=10, sent_packets=10)
        e = self.check("TCP_HORIZONTAL_SCAN", tcp_syn_targets=targets, tcp_syn_packets=10, sent_packets=10)
        self.assertEqual(e["unique_hosts"], 10)

    def test_syn_count_and_rate(self):
        self.check(seconds=9, tcp_syn_packets=99, sent_packets=99)
        self.check(seconds=11, tcp_syn_packets=100, sent_packets=100)
        e = self.check("HIGH_TCP_SYN_ACTIVITY", tcp_syn_packets=100, sent_packets=100)
        self.assertEqual(e["syn_packets_per_second"], 10)

    def test_volume_packet_rate(self):
        self.check(seconds=.4, sent_packets=99)
        self.check(seconds=.51, sent_packets=100)
        e = self.check("HIGH_TRAFFIC_VOLUME", seconds=.5, sent_packets=100)
        self.assertEqual(e["packets_per_second"], 200)

    def test_volume_bit_rate(self):
        self.check(seconds=1, received_packets=100, received_bytes=624999)
        e = self.check("HIGH_TRAFFIC_VOLUME", seconds=1, received_packets=100, received_bytes=625000)
        self.assertEqual(e["bits_per_second"], 5000000)
        self.assertEqual(e["direction"], "received")

    def test_reset_count_and_ratio(self):
        self.check(tcp_rst_packets=19, sent_packets=19)
        self.check(tcp_rst_packets=20, sent_packets=41)
        e = self.check("HIGH_TCP_RESET_ACTIVITY", "Low", tcp_rst_packets=20, sent_packets=40)
        self.assertEqual(e["rst_share"], .5)

    def test_one_way_count_and_ratio(self):
        self.check(flow_count=19, unidirectional_flows=19, sent_packets=19)
        self.check(flow_count=20, unidirectional_flows=15, sent_packets=20, received_packets=5)
        e = self.check("HIGH_ONE_WAY_FLOW_RATIO", "Low", flow_count=20,
                       unidirectional_flows=16, sent_packets=20, received_packets=4)
        self.assertEqual(e["one_way_ratio"], .8)
