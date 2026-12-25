import json

from contextlib import closing
from datetime import datetime

from database import db_manager


def get_traffic_statistics():
    """Calculate overall statistics for stored network traffic."""

    query = """
        SELECT
            COUNT(*) AS total_packets,
            COALESCE(SUM(packet_size), 0) AS total_bytes,
            COALESCE(AVG(packet_size), 0) AS average_packet_size,
            COALESCE(MIN(packet_size), 0) AS minimum_packet_size,
            COALESCE(MAX(packet_size), 0) AS maximum_packet_size,
            MIN(timestamp) AS first_packet_timestamp,
            MAX(timestamp) AS last_packet_timestamp
        FROM packets
    """

    with closing(db_manager.get_connection()) as connection:

        row = connection.execute(query).fetchone()

        statistics = dict(row)

    # Round the average packet size

    statistics["average_packet_size"] = round(
        statistics["average_packet_size"],
        2
    )

    # Calculate the recorded traffic time span

    statistics["capture_duration_seconds"] = 0.0

    first_timestamp = statistics["first_packet_timestamp"]
    last_timestamp = statistics["last_packet_timestamp"]

    if first_timestamp is not None and last_timestamp is not None:

        first_packet_time = datetime.fromisoformat(
            first_timestamp
        )

        last_packet_time = datetime.fromisoformat(
            last_timestamp
        )

        duration = (
            last_packet_time - first_packet_time
        ).total_seconds()

        statistics["capture_duration_seconds"] = round(
            duration,
            6
        )

    return statistics


def display_traffic_statistics():
    """Display overall traffic statistics in JSON format."""

    statistics = get_traffic_statistics()

    print("=" * 60)
    print("Network Traffic Analysis Bot")
    print("Traffic Statistics")
    print("=" * 60)

    print(json.dumps(statistics, indent=4))

    print("=" * 60)


if __name__ == "__main__":
    display_traffic_statistics()