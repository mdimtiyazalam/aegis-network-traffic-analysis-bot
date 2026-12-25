from scapy.all import IP, TCP

from config.settings import (
    MANAGEMENT_HOST_IP,
    MONITORING_SERVER_IP,
    MANAGEMENT_SSH_PORT,
    EXCLUDE_MANAGEMENT_SSH
)


def is_management_ssh(packet):
    """Identify SSH traffic between the management host and server."""

    # Management SSH must contain IPv4 and TCP layers
    if IP not in packet or TCP not in packet:
        return False

    # Extract IP addresses
    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    # Extract TCP ports
    source_port = packet[TCP].sport
    destination_port = packet[TCP].dport

    # Identify incoming management SSH traffic
    incoming_ssh = (
        source_ip == MANAGEMENT_HOST_IP
        and destination_ip == MONITORING_SERVER_IP
        and destination_port == MANAGEMENT_SSH_PORT
    )

    # Identify outgoing management SSH traffic
    outgoing_ssh = (
        source_ip == MONITORING_SERVER_IP
        and destination_ip == MANAGEMENT_HOST_IP
        and source_port == MANAGEMENT_SSH_PORT
    )

    return incoming_ssh or outgoing_ssh


def should_capture_packet(packet):
    """Determine whether a packet should be processed."""

    if EXCLUDE_MANAGEMENT_SSH and is_management_ssh(packet):
        return False

    return True