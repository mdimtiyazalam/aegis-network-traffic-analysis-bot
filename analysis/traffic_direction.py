import json

from contextlib import closing
from ipaddress import ip_address, ip_network

from config.settings import LAB_NETWORK
from database import db_manager


# 1. Monitored network configuration

LOCAL_NETWORK = ip_network(
    LAB_NETWORK,
    strict=False
)


# 2. Supported traffic directions

TRAFFIC_DIRECTIONS = (
    "Internal",
    "Inbound",
    "Outbound",
    "External",
    "Special",
    "Unknown"
)


# 3. IP address parsing

def parse_ip_address(address):
    """Safely convert stored IP metadata into an IP object."""

    if not isinstance(address, str):

        return None

    if not address.strip():

        return None

    try:

        return ip_address(address)

    except ValueError:

        return None


# 4. Special-purpose address identification

def is_special_address(address):
    """Identify addresses requiring special classification."""

    if (
        address.is_multicast
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
    ):

        return True

    if address.version == 4:

        if address == ip_address("255.255.255.255"):

            return True

        if (
            LOCAL_NETWORK.version == 4
            and LOCAL_NETWORK.prefixlen < 31
            and address in LOCAL_NETWORK
            and address in (
                LOCAL_NETWORK.network_address,
                LOCAL_NETWORK.broadcast_address
            )
        ):

            return True

    return False


# 5. Traffic direction classification

def classify_traffic_direction(
    source_ip,
    destination_ip
):
    """Classify communication relative to the monitored network."""

    source = parse_ip_address(source_ip)

    destination = parse_ip_address(destination_ip)

    # Reject missing or invalid IP addresses

    if source is None or destination is None:

        return "Unknown"

    # Different IP versions cannot represent
    # ordinary endpoints of the same IP packet

    if source.version != destination.version:

        return "Unknown"

    # Handle special-purpose communication

    if (
        is_special_address(source)
        or is_special_address(destination)
    ):

        return "Special"

    # Reject IP versions without a configured network

    if source.version != LOCAL_NETWORK.version:

        return "Unknown"

    # Determine subnet membership

    source_internal = source in LOCAL_NETWORK

    destination_internal = destination in LOCAL_NETWORK

    # Internal communication

    if source_internal and destination_internal:

        return "Internal"

    # Incoming communication

    if not source_internal and destination_internal:

        return "Inbound"

    # Outgoing communication

    if source_internal and not destination_internal:

        return "Outbound"

    # Both endpoints are outside the monitored network

    return "External"


# 6. Direction record creation

def create_direction_record(direction):
    """Create an initial traffic direction record."""

    return {
        "direction": direction,
        "packet_count": 0,
        "total_bytes": 0,
        "average_packet_size": 0.0,
        "packet_percentage": 0.0,
        "byte_percentage": 0.0,
        "protocol_distribution": {}
    }


# 7. Main traffic direction analysis engine

def get_traffic_direction_analysis():
    """Analyze stored traffic according to network direction."""

    query = """
        SELECT
            source_ip,
            destination_ip,
            protocol,
            COUNT(*) AS packet_count,
            SUM(packet_size) AS total_bytes
        FROM packets
        GROUP BY
            source_ip,
            destination_ip,
            protocol
    """

    directions = {
        direction: create_direction_record(direction)
        for direction in TRAFFIC_DIRECTIONS
    }

    total_packets = 0

    total_bytes = 0

    # 8. Process grouped packet metadata

    with closing(db_manager.get_connection()) as connection:

        rows = connection.execute(query)

        for row in rows:

            source_ip = row["source_ip"]

            destination_ip = row["destination_ip"]

            protocol = row["protocol"]

            packet_count = row["packet_count"]

            packet_bytes = row["total_bytes"]

            direction = classify_traffic_direction(
                source_ip,
                destination_ip
            )

            record = directions[direction]

            record["packet_count"] += packet_count

            record["total_bytes"] += packet_bytes

            total_packets += packet_count

            total_bytes += packet_bytes

            # 9. Track protocols within each direction

            protocols = record["protocol_distribution"]

            if protocol not in protocols:

                protocols[protocol] = {
                    "protocol": protocol,
                    "packet_count": 0,
                    "total_bytes": 0
                }

            protocols[protocol]["packet_count"] += (
                packet_count
            )

            protocols[protocol]["total_bytes"] += (
                packet_bytes
            )

    # 10. Calculate direction statistics

    for record in directions.values():

        packet_count = record["packet_count"]

        direction_bytes = record["total_bytes"]

        record["average_packet_size"] = (
            round(
                direction_bytes / packet_count,
                2
            )
            if packet_count > 0
            else 0.0
        )

        record["packet_percentage"] = (
            round(
                packet_count / total_packets * 100,
                2
            )
            if total_packets > 0
            else 0.0
        )

        record["byte_percentage"] = (
            round(
                direction_bytes / total_bytes * 100,
                2
            )
            if total_bytes > 0
            else 0.0
        )

        # 11. Calculate protocol-level statistics

        protocols = list(
            record["protocol_distribution"].values()
        )

        for protocol in protocols:

            protocol["packet_percentage"] = (
                round(
                    protocol["packet_count"]
                    / packet_count * 100,
                    2
                )
                if packet_count > 0
                else 0.0
            )

            protocol["byte_percentage"] = (
                round(
                    protocol["total_bytes"]
                    / direction_bytes * 100,
                    2
                )
                if direction_bytes > 0
                else 0.0
            )

        record["protocol_distribution"] = sorted(
            protocols,
            key=lambda entry: (
                -entry["packet_count"],
                entry["protocol"]
            )
        )

    # 12. Sort traffic directions

    direction_distribution = sorted(
        directions.values(),
        key=lambda entry: (
            -entry["packet_count"],
            entry["direction"]
        )
    )

    # 13. Identify the dominant traffic direction

    dominant_direction = (
        direction_distribution[0]["direction"]
        if total_packets > 0
        else None
    )

    active_directions = sum(
        entry["packet_count"] > 0
        for entry in direction_distribution
    )

    # 14. Return structured analysis results

    return {
        "monitored_network": str(LOCAL_NETWORK),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "active_directions": active_directions,
        "dominant_direction": dominant_direction,
        "direction_distribution": direction_distribution
    }


# 15. Display traffic direction analysis

def display_traffic_direction_analysis():
    """Display traffic direction results in JSON format."""

    analysis = get_traffic_direction_analysis()

    print("=" * 60)
    print("Network Traffic Analysis Bot")
    print("Traffic Direction Analysis")
    print("=" * 60)

    print(json.dumps(analysis, indent=4))

    print("=" * 60)


if __name__ == "__main__":

    display_traffic_direction_analysis()