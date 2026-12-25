import json

from contextlib import closing
from datetime import datetime, timedelta, timezone

from database import db_manager


# 1. Time-window configuration

DEFAULT_WINDOW_SECONDS = 300

DEFAULT_BUCKET_SECONDS = 10

MIN_BUCKET_SECONDS = 1

MAX_BUCKET_SECONDS = 3600

MAX_WINDOW_SECONDS = 86400

MAX_BUCKETS = 1440

UTC = timezone.utc

UNIX_EPOCH = datetime(
    1970, 1, 1,
    tzinfo=UTC
)


# 2. Timestamp parsing

def parse_timestamp(value):
    """Convert a timezone-aware timestamp into UTC."""

    if isinstance(value, str):

        try:

            value = datetime.fromisoformat(value)

        except ValueError as error:

            raise ValueError(
                "Invalid ISO 8601 timestamp."
            ) from error

    if not isinstance(value, datetime):

        raise ValueError(
            "Timestamp must be a string or datetime object."
        )

    if (
        value.tzinfo is None
        or value.utcoffset() is None
    ):

        raise ValueError(
            "Timestamp must contain timezone information."
        )

    return value.astimezone(UTC)


# 3. Timestamp formatting

def format_timestamp(value):
    """Return a consistent UTC timestamp."""

    return value.astimezone(UTC).isoformat(
        timespec="microseconds"
    )


# 4. Convert datetime into integer microseconds

def timestamp_to_microseconds(value):
    """Calculate microseconds elapsed since the Unix epoch."""

    difference = value - UNIX_EPOCH

    return (
        difference.days * 86400 * 1000000
        + difference.seconds * 1000000
        + difference.microseconds
    )


# 5. Calculate fixed bucket boundaries

def floor_timestamp(value, bucket_seconds):
    """Round a timestamp down to its fixed bucket boundary."""

    timestamp_us = timestamp_to_microseconds(
        value
    )

    bucket_us = bucket_seconds * 1000000

    boundary_us = (
        timestamp_us // bucket_us
    ) * bucket_us

    return UNIX_EPOCH + timedelta(
        microseconds=boundary_us
    )


# 6. Validate analysis parameters

def validate_window(
    start_time,
    end_time,
    bucket_seconds
):
    """Validate the requested analysis period."""

    if type(bucket_seconds) is not int:

        raise ValueError(
            "Bucket duration must be an integer."
        )

    if not (
        MIN_BUCKET_SECONDS
        <= bucket_seconds
        <= MAX_BUCKET_SECONDS
    ):

        raise ValueError(
            "Bucket duration must be between "
            "1 and 3600 seconds."
        )

    if start_time >= end_time:

        raise ValueError(
            "Start time must be earlier than end time."
        )

    duration = (
        end_time - start_time
    ).total_seconds()

    if duration > MAX_WINDOW_SECONDS:

        raise ValueError(
            "Analysis window cannot exceed 24 hours."
        )

    first_bucket = floor_timestamp(
        start_time,
        bucket_seconds
    )

    span_us = timestamp_to_microseconds(
        end_time
    ) - timestamp_to_microseconds(
        first_bucket
    )

    bucket_us = bucket_seconds * 1000000

    bucket_count = (
        span_us + bucket_us - 1
    ) // bucket_us

    if bucket_count > MAX_BUCKETS:

        raise ValueError(
            "Analysis cannot exceed 1440 buckets."
        )


# 7. Resolve analysis start and end times

def resolve_window(
    start_time,
    end_time,
    bucket_seconds
):
    """Resolve default or custom analysis timestamps."""

    if end_time is None:

        end_time = datetime.now(UTC)

    else:

        end_time = parse_timestamp(
            end_time
        )

    if start_time is None:

        start_time = end_time - timedelta(
            seconds=DEFAULT_WINDOW_SECONDS
        )

    else:

        start_time = parse_timestamp(
            start_time
        )

    validate_window(
        start_time,
        end_time,
        bucket_seconds
    )

    return start_time, end_time


# 8. Create individual time-bucket records

def create_bucket(
    bucket_start,
    bucket_end,
    window_start,
    window_end
):
    """Create an initial traffic bucket."""

    effective_start = max(
        bucket_start,
        window_start
    )

    effective_end = min(
        bucket_end,
        window_end
    )

    duration = (
        effective_end - effective_start
    ).total_seconds()

    return {
        "bucket_start": format_timestamp(
            bucket_start
        ),
        "bucket_end": format_timestamp(
            bucket_end
        ),
        "effective_start": format_timestamp(
            effective_start
        ),
        "effective_end": format_timestamp(
            effective_end
        ),
        "duration_seconds": duration,
        "packet_count": 0,
        "total_bytes": 0,
        "average_packet_size": 0.0,
        "packets_per_second": 0.0,
        "bytes_per_second": 0.0,
        "bits_per_second": 0.0,
        "protocol_distribution": {}
    }


# 9. Generate all required buckets

def generate_buckets(
    start_time,
    end_time,
    bucket_seconds
):
    """Generate fixed buckets covering the requested window."""

    buckets = {}

    current = floor_timestamp(
        start_time,
        bucket_seconds
    )

    interval = timedelta(
        seconds=bucket_seconds
    )

    while current < end_time:

        next_boundary = current + interval

        buckets[current] = create_bucket(
            current,
            next_boundary,
            start_time,
            end_time
        )

        current = next_boundary

    return buckets


# 10. Retrieve candidate packets

def get_window_packets(
    connection,
    start_time,
    end_time
):
    """Retrieve candidate packets using the timestamp index."""

    lower_bound = start_time.strftime(
        "%Y-%m-%dT%H:%M:%S"
    )

    upper_bound = (
        end_time.replace(microsecond=0)
        + timedelta(seconds=1)
    ).strftime(
        "%Y-%m-%dT%H:%M:%S"
    )

    query = """
        SELECT
            timestamp,
            protocol,
            packet_size
        FROM packets
        WHERE timestamp >= ?
        AND timestamp < ?
        ORDER BY timestamp ASC
    """

    return connection.execute(
        query,
        (
            lower_bound,
            upper_bound
        )
    )


# 11. Update bucket activity

def update_bucket(
    bucket,
    protocol,
    packet_size
):
    """Add packet metadata to a time bucket."""

    bucket["packet_count"] += 1

    bucket["total_bytes"] += packet_size

    protocols = bucket["protocol_distribution"]

    if protocol not in protocols:

        protocols[protocol] = {
            "protocol": protocol,
            "packet_count": 0,
            "total_bytes": 0
        }

    protocols[protocol]["packet_count"] += 1

    protocols[protocol]["total_bytes"] += packet_size


# 12. Finalize bucket statistics

def finalize_bucket(bucket):
    """Calculate traffic rates and protocol statistics."""

    packet_count = bucket["packet_count"]

    total_bytes = bucket["total_bytes"]

    duration = bucket["duration_seconds"]

    bucket["average_packet_size"] = (
        round(total_bytes / packet_count, 2)
        if packet_count > 0
        else 0.0
    )

    if duration > 0:

        bucket["packets_per_second"] = round(
            packet_count / duration,
            2
        )

        bucket["bytes_per_second"] = round(
            total_bytes / duration,
            2
        )

        bucket["bits_per_second"] = round(
            total_bytes * 8 / duration,
            2
        )

    protocols = list(
        bucket["protocol_distribution"].values()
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
                / total_bytes * 100,
                2
            )
            if total_bytes > 0
            else 0.0
        )

    bucket["protocol_distribution"] = sorted(
        protocols,
        key=lambda entry: (
            -entry["packet_count"],
            entry["protocol"]
        )
    )

    return bucket


# 13. Main time-window analysis engine

def get_time_window_analysis(
    start_time=None,
    end_time=None,
    bucket_seconds=DEFAULT_BUCKET_SECONDS,
    include_empty_buckets=True
):
    """Analyze stored network traffic within a time window."""

    if type(include_empty_buckets) is not bool:

        raise ValueError(
            "include_empty_buckets must be a boolean."
        )

    start_time, end_time = resolve_window(
        start_time,
        end_time,
        bucket_seconds
    )

    buckets = generate_buckets(
        start_time,
        end_time,
        bucket_seconds
    )

    invalid_timestamps = 0

    # 14. Retrieve and process packet metadata

    with closing(db_manager.get_connection()) as connection:

        rows = get_window_packets(
            connection,
            start_time,
            end_time
        )

        for row in rows:

            try:

                packet_time = parse_timestamp(
                    row["timestamp"]
                )

            except ValueError:

                invalid_timestamps += 1

                continue

            # Exact half-open interval filtering

            if not (
                start_time <= packet_time < end_time
            ):

                continue

            bucket_start = floor_timestamp(
                packet_time,
                bucket_seconds
            )

            update_bucket(
                buckets[bucket_start],
                row["protocol"],
                row["packet_size"]
            )

    # 15. Finalize all buckets

    all_buckets = [
        finalize_bucket(bucket)
        for bucket in buckets.values()
    ]

    total_packets = sum(
        bucket["packet_count"]
        for bucket in all_buckets
    )

    total_bytes = sum(
        bucket["total_bytes"]
        for bucket in all_buckets
    )

    duration = (
        end_time - start_time
    ).total_seconds()

    active_buckets = [
        bucket
        for bucket in all_buckets
        if bucket["packet_count"] > 0
    ]

    # 16. Identify peak packet and byte activity

    peak_packet_bucket = (
        max(
            active_buckets,
            key=lambda bucket: bucket["packet_count"]
        )
        if active_buckets
        else None
    )

    peak_byte_bucket = (
        max(
            active_buckets,
            key=lambda bucket: bucket["total_bytes"]
        )
        if active_buckets
        else None
    )

    # 17. Select returned buckets

    returned_buckets = (
        all_buckets
        if include_empty_buckets
        else active_buckets
    )

    # 18. Return structured analysis results

    return {
        "timezone": "UTC",
        "window_start": format_timestamp(
            start_time
        ),
        "window_end": format_timestamp(
            end_time
        ),
        "window_duration_seconds": duration,
        "bucket_duration_seconds": bucket_seconds,
        "total_buckets": len(all_buckets),
        "active_buckets": len(active_buckets),
        "empty_buckets": (
            len(all_buckets) - len(active_buckets)
        ),
        "returned_buckets": len(returned_buckets),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "average_packets_per_second": round(
            total_packets / duration,
            2
        ),
        "average_bytes_per_second": round(
            total_bytes / duration,
            2
        ),
        "average_bits_per_second": round(
            total_bytes * 8 / duration,
            2
        ),
        "invalid_candidate_timestamps": invalid_timestamps,
        "peak_packet_bucket": peak_packet_bucket,
        "peak_byte_bucket": peak_byte_bucket,
        "time_buckets": returned_buckets
    }


# 19. Display time-window analysis

def display_time_window_analysis(
    start_time=None,
    end_time=None,
    bucket_seconds=DEFAULT_BUCKET_SECONDS,
    include_empty_buckets=True
):
    """Display time-window analysis results in JSON format."""

    analysis = get_time_window_analysis(
        start_time=start_time,
        end_time=end_time,
        bucket_seconds=bucket_seconds,
        include_empty_buckets=include_empty_buckets
    )

    print("=" * 60)
    print("Network Traffic Analysis Bot")
    print("Time-Window Analysis")
    print("=" * 60)

    print(json.dumps(analysis, indent=4))

    print("=" * 60)


if __name__ == "__main__":

    display_time_window_analysis()