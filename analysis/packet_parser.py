from datetime import datetime, timezone

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP


def parse_packet(packet):
    """Extract structured metadata from a network packet."""

    packet_data = {
        "timestamp": datetime.fromtimestamp(
            float(packet.time), tz=timezone.utc
        ).isoformat(),

        "source_ip": None,
        "destination_ip": None,
        "protocol": "OTHER",
        "source_port": None,
        "destination_port": None,
        "packet_size": len(packet),
        "tcp_flags": None,
        "icmp_type": None,
        "icmp_code": None
    }

    # IPv4 packet
    if IP in packet:
        packet_data["source_ip"] = packet[IP].src
        packet_data["destination_ip"] = packet[IP].dst
        packet_data["protocol"] = "IPv4"

    # IPv6 packet
    elif IPv6 in packet:
        packet_data["source_ip"] = packet[IPv6].src
        packet_data["destination_ip"] = packet[IPv6].dst
        packet_data["protocol"] = "IPv6"

    # ARP packet
    elif ARP in packet:
        packet_data["source_ip"] = packet[ARP].psrc
        packet_data["destination_ip"] = packet[ARP].pdst
        packet_data["protocol"] = "ARP"

        return packet_data

    # TCP packet
    if TCP in packet:
        packet_data["protocol"] = "TCP"
        packet_data["source_port"] = int(packet[TCP].sport)
        packet_data["destination_port"] = int(packet[TCP].dport)
        packet_data["tcp_flags"] = str(packet[TCP].flags)

    # UDP packet
    elif UDP in packet:
        packet_data["protocol"] = "UDP"
        packet_data["source_port"] = int(packet[UDP].sport)
        packet_data["destination_port"] = int(packet[UDP].dport)

    # ICMP packet
    elif ICMP in packet:
        packet_data["protocol"] = "ICMP"
        packet_data["icmp_type"] = int(packet[ICMP].type)
        packet_data["icmp_code"] = int(packet[ICMP].code)

    return packet_data