import json

from contextlib import closing
from ipaddress import ip_address, ip_network

from config.settings import LAB_NETWORK
from database import db_manager


# 1. Lab network configuration

LOCAL_NETWORK = ip_network(
    LAB_NETWORK,
    strict=False
)


# 2. IP address validation

def is_host_address(address):
    """Determine whether an address represents a host endpoint."""

    if not address:

        return False

    try:

        parsed_address = ip_address(address)

    except ValueError:

        return False

    if parsed_address.is_multicast:

        return False

    if parsed_address.is_unspecified:

        return False

    if parsed_address.is_loopback:

        return False

    if parsed_address.version == 4:

        if parsed_address == ip_address("255.255.255.255"):

            return False

        if (
            LOCAL_NETWORK.version == 4
            and LOCAL_NETWORK.prefixlen < 31
            and parsed_address in LOCAL_NETWORK
            and parsed_address in (
                LOCAL_NETWORK.network_address,
                LOCAL_NETWORK.broadcast_address
            )
        ):

            return False

    return True


# 3. Host record creation

def create_host_record(address):
    """Create an initial host activity record."""

    return {
        "ip_address": address,
        "ip_version": ip_address(address).version,
        "packets_sent": 0,
        "packets_received": 0,
        "bytes_sent": 0,
        "bytes_received": 0,
        "total_packet_activity": 0,
        "total_byte_activity": 0,
        "unique_peers": 0,
        "peers": set(),
        "protocols": set(),
        "first_seen": None,
        "last_seen": None
    }


# 4. Host timestamp tracking

def update_host_timestamps(
    host,
    first_timestamp,
    last_timestamp
):
    """Update the earliest and latest observed activity."""

    if (
        host["first_seen"] is None
        or first_timestamp < host["first_seen"]
    ):

        host["first_seen"] = first_timestamp

    if (
        host["last_seen"] is None
        or last_timestamp > host["last_seen"]
    ):

        host["last_seen"] = last_timestamp


# 5. Host analysis engine

def get_host_analysis():
    """Analyze individual IP address activity."""

    query = """
        SELECT
            source_ip,
            destination_ip,
            protocol,
            COUNT(*) AS packet_count,
            SUM(packet_size) AS total_bytes,
            MIN(timestamp) AS first_seen,
            MAX(timestamp) AS last_seen
        FROM packets
        GROUP BY
            source_ip,
            destination_ip,
            protocol
    """

    with closing(db_manager.get_connection()) as connection:

        rows = connection.execute(query).fetchall()

    hosts = {}

    # 6. Process grouped network activity

    for row in rows:

        source = row["source_ip"]
        destination = row["destination_ip"]

        protocol = row["protocol"]
        packet_count = row["packet_count"]
        total_bytes = row["total_bytes"]

        first_seen = row["first_seen"]
        last_seen = row["last_seen"]

        valid_source = is_host_address(source)
        valid_destination = is_host_address(destination)

        if valid_source:

            source = str(ip_address(source))

        if valid_destination:

            destination = str(ip_address(destination))

        # 7. Source host activity

        if valid_source:

            if source not in hosts:

                hosts[source] = create_host_record(
                    source
                )

            source_host = hosts[source]

            source_host["packets_sent"] += packet_count

            source_host["bytes_sent"] += total_bytes

            source_host["protocols"].add(protocol)

            if valid_destination and source != destination:

                source_host["peers"].add(destination)

            update_host_timestamps(
                source_host,
                first_seen,
                last_seen
            )

        # 8. Destination host activity

        if valid_destination:

            if destination not in hosts:

                hosts[destination] = create_host_record(
                    destination
                )

            destination_host = hosts[destination]

            destination_host["packets_received"] += packet_count

            destination_host["bytes_received"] += total_bytes

            destination_host["protocols"].add(protocol)

            if valid_source and source != destination:

                destination_host["peers"].add(source)

            update_host_timestamps(
                destination_host,
                first_seen,
                last_seen
            )

    # 9. Finalize host statistics

    for host in hosts.values():

        host["total_packet_activity"] = (
            host["packets_sent"]
            + host["packets_received"]
        )

        host["total_byte_activity"] = (
            host["bytes_sent"]
            + host["bytes_received"]
        )

        host["unique_peers"] = len(
            host["peers"]
        )

        host["peers"] = sorted(
            host["peers"]
        )

        host["protocols"] = sorted(
            host["protocols"]
        )

    # 10. Sort hosts by packet activity

    host_distribution = sorted(
        hosts.values(),
        key=lambda host: (
            -host["total_packet_activity"],
            host["ip_version"],
            int(ip_address(host["ip_address"]))
        )
    )

    # 11. Identify the most active host

    most_active_host = (
        host_distribution[0]["ip_address"]
        if host_distribution
        else None
    )

    # 12. Return structured analysis results

    return {
        "unique_hosts": len(host_distribution),
        "ipv4_hosts": sum(
            host["ip_version"] == 4
            for host in host_distribution
        ),
        "ipv6_hosts": sum(
            host["ip_version"] == 6
            for host in host_distribution
        ),
        "most_active_host": most_active_host,
        "host_distribution": host_distribution
    }


# 13. Display host analysis

def display_host_analysis():
    """Display host analysis results in JSON format."""

    analysis = get_host_analysis()

    print("=" * 60)
    print("Network Traffic Analysis Bot")
    print("Host Analysis")
    print("=" * 60)

    print(json.dumps(analysis, indent=4))

    print("=" * 60)


if __name__ == "__main__":

    display_host_analysis()