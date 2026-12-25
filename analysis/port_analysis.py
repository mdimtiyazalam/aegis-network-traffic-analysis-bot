import json

from contextlib import closing

from config.settings import HONEYPOT_PORT
from database import db_manager


# 1. Common network service mappings

COMMON_SERVICES = {
    ("TCP", 20): "FTP Data",
    ("TCP", 21): "FTP Control",
    ("TCP", 22): "SSH",
    ("TCP", 23): "Telnet",
    ("TCP", 25): "SMTP",
    ("TCP", 53): "DNS",
    ("UDP", 53): "DNS",
    ("UDP", 67): "DHCP Server",
    ("UDP", 68): "DHCP Client",
    ("TCP", 80): "HTTP",
    ("TCP", 110): "POP3",
    ("UDP", 123): "NTP",
    ("TCP", 135): "Microsoft RPC",
    ("UDP", 137): "NetBIOS Name Service",
    ("UDP", 138): "NetBIOS Datagram",
    ("TCP", 139): "NetBIOS Session",
    ("TCP", 143): "IMAP",
    ("UDP", 161): "SNMP",
    ("UDP", 162): "SNMP Trap",
    ("TCP", 389): "LDAP",
    ("TCP", 443): "HTTPS",
    ("UDP", 443): "QUIC / HTTP3",
    ("TCP", 445): "SMB",
    ("TCP", 465): "SMTPS",
    ("UDP", 500): "IKE",
    ("TCP", 587): "SMTP Submission",
    ("TCP", 636): "LDAPS",
    ("TCP", 993): "IMAPS",
    ("TCP", 995): "POP3S",
    ("TCP", 1433): "Microsoft SQL Server",
    ("TCP", 3306): "MySQL",
    ("TCP", 3389): "RDP",
    ("UDP", 3389): "RDP",
    ("TCP", 5432): "PostgreSQL",
    ("UDP", 5353): "mDNS",
    ("UDP", 5355): "LLMNR",
    ("TCP", 6379): "Redis",
    ("TCP", 8080): "Alternative HTTP",
    ("TCP", 8443): "Alternative HTTPS",
    ("TCP", 27017): "MongoDB"
}


# 2. Port validation

def is_valid_port(port):
    """Determine whether a port number is valid."""

    return (
        type(port) is int
        and 0 <= port <= 65535
    )


# 3. Port category classification

def get_port_category(port):
    """Classify a port according to its numerical range."""

    if not is_valid_port(port):

        return "Invalid"

    if port == 0:

        return "Reserved"

    if port <= 1023:

        return "System"

    if port <= 49151:

        return "User"

    return "Dynamic/Private"


# 4. Network service identification

def get_service_name(protocol, port):
    """Return a likely service associated with a port."""

    if not is_valid_port(port):

        return "Unknown"

    if port == 0:

        return "Reserved"

    if (
        protocol == "TCP"
        and port == HONEYPOT_PORT
    ):

        return "ARGUS SSH Honeypot (Lab)"

    return COMMON_SERVICES.get(
        (protocol, port),
        "Unknown"
    )


# 5. Individual port distribution

def get_port_distribution(connection, direction):
    """Calculate source or destination port statistics."""

    if direction == "source":

        port_column = "source_port"
        peer_column = "destination_ip"

    elif direction == "destination":

        port_column = "destination_port"
        peer_column = "source_ip"

    else:

        raise ValueError(
            "Direction must be source or destination."
        )

    query = f"""
        SELECT
            protocol,
            {port_column} AS port,
            COUNT(*) AS packet_count,
            SUM(packet_size) AS total_bytes,
            AVG(packet_size) AS average_packet_size,
            COUNT(DISTINCT {peer_column}) AS unique_peer_ips
        FROM packets
        WHERE protocol IN ('TCP', 'UDP')
            AND {port_column} IS NOT NULL
        GROUP BY protocol, {port_column}
        ORDER BY
            packet_count DESC,
            protocol ASC,
            port ASC
    """

    rows = connection.execute(query).fetchall()

    distribution = [
        dict(row) for row in rows
    ]

    total_packets = sum(
        entry["packet_count"]
        for entry in distribution
    )

    total_bytes = sum(
        entry["total_bytes"]
        for entry in distribution
    )

    # 6. Enrich individual port records

    for entry in distribution:

        protocol = entry["protocol"]
        port = entry["port"]

        entry["service"] = get_service_name(
            protocol,
            port
        )

        entry["category"] = get_port_category(
            port
        )

        entry["average_packet_size"] = round(
            entry["average_packet_size"],
            2
        )

        entry["packet_percentage"] = (
            round(
                entry["packet_count"]
                / total_packets * 100,
                2
            )
            if total_packets > 0
            else 0.0
        )

        entry["byte_percentage"] = (
            round(
                entry["total_bytes"]
                / total_bytes * 100,
                2
            )
            if total_bytes > 0
            else 0.0
        )

    return distribution


# 7. Main port analysis engine

def get_port_analysis():
    """Analyze observed TCP and UDP port activity."""

    query = """
        SELECT
            COUNT(*) AS total_packets,

            COUNT(
                CASE
                    WHEN protocol = 'TCP'
                    THEN 1
                END
            ) AS tcp_packets,

            COUNT(
                CASE
                    WHEN protocol = 'UDP'
                    THEN 1
                END
            ) AS udp_packets,

            COUNT(
                CASE
                    WHEN protocol IN ('TCP', 'UDP')
                    AND (
                        source_port IS NOT NULL
                        OR destination_port IS NOT NULL
                    )
                    THEN 1
                END
            ) AS packets_with_ports,

            COUNT(
                CASE
                    WHEN protocol IN ('TCP', 'UDP')
                    AND source_port IS NOT NULL
                    THEN 1
                END
            ) AS packets_with_source_port,

            COUNT(
                CASE
                    WHEN protocol IN ('TCP', 'UDP')
                    AND destination_port IS NOT NULL
                    THEN 1
                END
            ) AS packets_with_destination_port

        FROM packets
    """

    with closing(db_manager.get_connection()) as connection:

        # Use a consistent database snapshot

        connection.execute("BEGIN")

        summary = dict(
            connection.execute(query).fetchone()
        )

        source_distribution = get_port_distribution(
            connection,
            "source"
        )

        destination_distribution = get_port_distribution(
            connection,
            "destination"
        )

        connection.commit()

    # 8. Calculate unique port counts

    summary["unique_source_ports"] = len(
        {
            entry["port"]
            for entry in source_distribution
        }
    )

    summary["unique_destination_ports"] = len(
        {
            entry["port"]
            for entry in destination_distribution
        }
    )

    summary["unique_source_protocol_ports"] = len(
        source_distribution
    )

    summary["unique_destination_protocol_ports"] = len(
        destination_distribution
    )

    # 9. Identify the most active ports

    summary["most_active_source_port"] = (
        {
            "protocol": source_distribution[0]["protocol"],
            "port": source_distribution[0]["port"],
            "service": source_distribution[0]["service"],
            "packet_count": source_distribution[0]["packet_count"]
        }
        if source_distribution
        else None
    )

    summary["most_active_destination_port"] = (
        {
            "protocol": destination_distribution[0]["protocol"],
            "port": destination_distribution[0]["port"],
            "service": destination_distribution[0]["service"],
            "packet_count": destination_distribution[0]["packet_count"]
        }
        if destination_distribution
        else None
    )

    # 10. Include detailed port distributions

    summary["source_port_distribution"] = (
        source_distribution
    )

    summary["destination_port_distribution"] = (
        destination_distribution
    )

    return summary


# 11. Display port analysis

def display_port_analysis():
    """Display port analysis results in JSON format."""

    analysis = get_port_analysis()

    print("=" * 60)
    print("Network Traffic Analysis Bot")
    print("Port Analysis")
    print("=" * 60)

    print(json.dumps(analysis, indent=4))

    print("=" * 60)


if __name__ == "__main__":

    display_port_analysis()