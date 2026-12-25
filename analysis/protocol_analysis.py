import json

from contextlib import closing

from database import db_manager


def get_protocol_analysis():
    """Analyze the distribution of stored network protocols."""

    query = """
        SELECT
            protocol,
            COUNT(*) AS packet_count,
            SUM(packet_size) AS total_bytes,
            AVG(packet_size) AS average_packet_size
        FROM packets
        GROUP BY protocol
        ORDER BY packet_count DESC, protocol ASC
    """

    # 1. Retrieve grouped protocol statistics

    with closing(db_manager.get_connection()) as connection:

        rows = connection.execute(query).fetchall()

        protocols = [
            dict(row) for row in rows
        ]

    # 2. Calculate overall totals

    total_packets = sum(
        protocol["packet_count"]
        for protocol in protocols
    )

    total_bytes = sum(
        protocol["total_bytes"]
        for protocol in protocols
    )

    # 3. Calculate individual protocol percentages

    for protocol in protocols:

        protocol["average_packet_size"] = round(
            protocol["average_packet_size"],
            2
        )

        protocol["packet_percentage"] = (
            round(
                protocol["packet_count"]
                / total_packets * 100,
                2
            )
            if total_packets > 0
            else 0.0
        )

        protocol["byte_percentage"] = (
            round(
                protocol["total_bytes"]
                / total_bytes * 100,
                2
            )
            if total_bytes > 0
            else 0.0
        )

    # 4. Identify the dominant protocol

    dominant_protocol = (
        protocols[0]["protocol"]
        if protocols
        else None
    )

    # 5. Return structured analysis results

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "unique_protocols": len(protocols),
        "dominant_protocol": dominant_protocol,
        "protocol_distribution": protocols
    }


def display_protocol_analysis():
    """Display protocol analysis results in JSON format."""

    analysis = get_protocol_analysis()

    print("=" * 60)
    print("Network Traffic Analysis Bot")
    print("Protocol Analysis")
    print("=" * 60)

    print(json.dumps(analysis, indent=4))

    print("=" * 60)


if __name__ == "__main__":

    display_protocol_analysis()