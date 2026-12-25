import sqlite3
import argparse
import json
import hashlib

from contextlib import closing
from datetime import datetime, timedelta, timezone

from config.settings import (
    FLOW_SUPPORTED_PROTOCOLS,
    FLOW_IDLE_TIMEOUTS,
    FLOW_ACTIVE_TIMEOUT,
    FLOW_DEFAULT_WINDOW_SECONDS,
    FLOW_MAX_WINDOW_SECONDS,
    FLOW_DEFAULT_RESULT_LIMIT,
    FLOW_MAX_RESULT_LIMIT
)

from database import db_manager

from analysis.time_window_analysis import (
    parse_timestamp,
    format_timestamp
)

from analysis.traffic_direction import (
    parse_ip_address,
    classify_traffic_direction
)


# 1. Transport protocols

TRANSPORT_PROTOCOLS = (
    "TCP",
    "UDP"
)


# 2. Port validation

def is_valid_flow_port(port):
    """Validate a transport-layer port number."""

    return (
        type(port) is int
        and 0 <= port <= 65535
    )


# 3. Endpoint creation

def create_endpoint(address, port=None):
    """Create a normalized network endpoint."""

    parsed_address = parse_ip_address(address)

    if parsed_address is None:

        return None

    if port is not None:

        if not is_valid_flow_port(port):

            return None

    return (
        str(parsed_address),
        port
    )


# 4. Endpoint sorting

def endpoint_sort_key(endpoint):
    """Generate a numerical endpoint sorting key."""

    address, port = endpoint

    parsed_address = parse_ip_address(address)

    return (
        parsed_address.version,
        int(parsed_address),
        str(parsed_address),
        port if port is not None else -1
    )


# 5. Packet endpoint extraction

def get_packet_endpoints(packet):
    """Extract validated endpoints from packet metadata."""

    protocol = packet["protocol"]

    if protocol not in FLOW_SUPPORTED_PROTOCOLS:

        return None

    source_ip = parse_ip_address(
        packet["source_ip"]
    )

    destination_ip = parse_ip_address(
        packet["destination_ip"]
    )

    if source_ip is None or destination_ip is None:

        return None

    if source_ip.version != destination_ip.version:

        return None

    # Verify protocol and IP version consistency

    if protocol in ("IPv4", "ICMP"):

        if source_ip.version != 4:

            return None

    elif protocol == "IPv6":

        if source_ip.version != 6:

            return None

    # TCP and UDP require valid port numbers

    if protocol in TRANSPORT_PROTOCOLS:

        source_port = packet["source_port"]

        destination_port = packet["destination_port"]

        if not is_valid_flow_port(source_port):

            return None

        if not is_valid_flow_port(destination_port):

            return None

    else:

        source_port = None

        destination_port = None

    source_endpoint = create_endpoint(
        str(source_ip),
        source_port
    )

    destination_endpoint = create_endpoint(
        str(destination_ip),
        destination_port
    )

    return (
        source_endpoint,
        destination_endpoint
    )


# 6. Canonical flow key generation

def create_flow_key(packet):
    """Generate a consistent bidirectional flow key."""

    endpoints = get_packet_endpoints(packet)

    if endpoints is None:

        return None

    source_endpoint, destination_endpoint = endpoints

    ordered_endpoints = sorted(
        endpoints,
        key=endpoint_sort_key
    )

    return (
        packet["protocol"],
        ordered_endpoints[0],
        ordered_endpoints[1]
    )


# 7. Packet orientation

def get_packet_orientation(
    packet,
    forward_source,
    forward_destination
):
    """Determine packet direction within a flow."""

    endpoints = get_packet_endpoints(packet)

    if endpoints is None:

        return None

    source_endpoint, destination_endpoint = endpoints

    if (
        source_endpoint == forward_source
        and destination_endpoint == forward_destination
    ):

        return "Forward"

    if (
        source_endpoint == forward_destination
        and destination_endpoint == forward_source
    ):

        return "Reverse"

    return None


# 8. TCP flag definitions

TCP_FLAG_NAMES = {
    "F": "FIN",
    "S": "SYN",
    "R": "RST",
    "P": "PSH",
    "A": "ACK",
    "U": "URG",
    "E": "ECE",
    "C": "CWR",
    "N": "NS"
}


# 9. TCP flag counter initialization

def create_tcp_flag_counters():
    """Create independent counters for TCP flags."""

    return {
        flag_name: 0
        for flag_name in TCP_FLAG_NAMES.values()
    }


# 10. Flow ID generation

def generate_flow_id(
    flow_key,
    first_seen,
    first_packet_id
):
    """Generate a deterministic identifier for a flow."""

    if flow_key is None:

        raise ValueError(
            "A valid flow key is required."
        )

    if (
        type(first_packet_id) is not int
        or first_packet_id <= 0
    ):

        raise ValueError(
            "Packet ID must be a positive integer."
        )

    normalized_timestamp = format_timestamp(
        parse_timestamp(first_seen)
    )

    identity_data = {
        "flow_key": flow_key,
        "first_seen": normalized_timestamp,
        "first_packet_id": first_packet_id
    }

    serialized_identity = json.dumps(
        identity_data,
        sort_keys=True,
        separators=(",", ":")
    )

    flow_id = hashlib.sha256(
        serialized_identity.encode("utf-8")
    ).hexdigest()

    return flow_id


# 11. Flow record creation

def create_flow_record(packet):
    """Initialize a new observed network flow."""

    endpoints = get_packet_endpoints(packet)

    if endpoints is None:

        raise ValueError(
            "Packet does not contain valid flow endpoints."
        )

    flow_key = create_flow_key(packet)

    source_endpoint, destination_endpoint = endpoints

    source_ip, source_port = source_endpoint

    destination_ip, destination_port = destination_endpoint

    protocol = packet["protocol"]

    packet_time = parse_timestamp(
        packet["timestamp"]
    )

    first_seen = format_timestamp(
        packet_time
    )

    packet_id = packet["id"]

    flow_id = generate_flow_id(
        flow_key,
        first_seen,
        packet_id
    )

    return {

        # Identification

        "flow_id": flow_id,
        "flow_key": flow_key,
        "protocol": protocol,

        "first_packet_id": packet_id,
        "last_packet_id": packet_id,

        # Network endpoints

        "forward_source": source_endpoint,
        "forward_destination": destination_endpoint,

        "source_ip": source_ip,
        "destination_ip": destination_ip,

        "source_port": source_port,
        "destination_port": destination_port,

        "ip_version": parse_ip_address(
            source_ip
        ).version,

        # Timing information

        "first_seen": first_seen,
        "last_seen": first_seen,

        "duration_seconds": 0.0,

        # Packet counters

        "packet_count": 0,
        "forward_packets": 0,
        "reverse_packets": 0,

        # Byte counters

        "total_bytes": 0,
        "forward_bytes": 0,
        "reverse_bytes": 0,

        # Packet size statistics

        "minimum_packet_size": None,
        "maximum_packet_size": None,
        "average_packet_size": 0.0,

        # Traffic rates

        "packets_per_second": 0.0,
        "bytes_per_second": 0.0,
        "bits_per_second": 0.0,

        # TCP flag statistics

        "tcp_flag_counts": (
            create_tcp_flag_counters()
            if protocol == "TCP"
            else None
        ),

        "forward_tcp_flag_counts": (
            create_tcp_flag_counters()
            if protocol == "TCP"
            else None
        ),

        "reverse_tcp_flag_counts": (
            create_tcp_flag_counters()
            if protocol == "TCP"
            else None
        ),

        # TCP termination tracking

        "forward_fin_seen": False,
        "reverse_fin_seen": False,

        "tcp_reset_seen": False,

        "forward_fin_ack_observed": False,
        "reverse_fin_ack_observed": False,

        # Lifecycle information

        "state": "Active",

        "expiration_reason": None,

        "closed_at": None,

        "idle_timeout_seconds": (
            FLOW_IDLE_TIMEOUTS[protocol]
        ),

        "active_timeout_seconds": (
            FLOW_ACTIVE_TIMEOUT
        ),

        # Network direction classification

        "forward_traffic_direction": (
            classify_traffic_direction(
                source_ip,
                destination_ip
            )
        ),

        "reverse_traffic_direction": (
            classify_traffic_direction(
                destination_ip,
                source_ip
            )
        )
    }


# 12. Packet size validation

def is_valid_packet_size(packet_size):
    """Validate the stored packet size."""

    return (
        type(packet_size) is int
        and packet_size >= 0
    )


# 13. Flow update validation

def validate_flow_packet(flow, packet):
    """Validate a packet before updating a flow."""

    # Reject inactive flows

    if flow["state"] != "Active":

        raise ValueError(
            "Cannot update an inactive flow."
        )

    # Verify canonical flow identity

    packet_flow_key = create_flow_key(packet)

    if packet_flow_key is None:

        raise ValueError(
            "Packet does not contain a valid flow key."
        )

    if packet_flow_key != flow["flow_key"]:

        raise ValueError(
            "Packet does not belong to this flow."
        )

    # Validate packet ID

    packet_id = packet["id"]

    if (
        type(packet_id) is not int
        or packet_id <= 0
    ):

        raise ValueError(
            "Packet ID must be a positive integer."
        )

    # Validate packet size

    packet_size = packet["packet_size"]

    if not is_valid_packet_size(packet_size):

        raise ValueError(
            "Packet size must be a non-negative integer."
        )

    # Validate packet timestamp

    packet_time = parse_timestamp(
        packet["timestamp"]
    )

    last_seen = parse_timestamp(
        flow["last_seen"]
    )

    # Verify chronological processing

    if packet_time < last_seen:

        raise ValueError(
            "Packet timestamp precedes the last observed packet."
        )

    # Verify the first packet matches initialization

    if flow["packet_count"] == 0:

        if (
            packet_id != flow["first_packet_id"]
            or packet_time != parse_timestamp(
                flow["first_seen"]
            )
        ):

            raise ValueError(
                "First packet does not match flow initialization."
            )

    # Maintain deterministic ordering for equal timestamps

    elif (
        packet_time == last_seen
        and packet_id <= flow["last_packet_id"]
    ):

        raise ValueError(
            "Packet ordering is invalid or duplicated."
        )

    # Verify that the flow has not reached a timeout

    if get_flow_expiration(
        flow,
        packet_time
    ) is not None:

        raise ValueError(
            "Flow timeout reached; expire the flow "
            "before creating a new one."
        )

    # Determine packet orientation

    orientation = get_packet_orientation(
        packet,
        flow["forward_source"],
        flow["forward_destination"]
    )

    if orientation is None:

        raise ValueError(
            "Packet orientation could not be determined."
        )

    if (
        flow["packet_count"] == 0
        and orientation != "Forward"
    ):

        raise ValueError(
            "First packet must match the forward endpoints."
        )

    # Return validated metadata

    return {
        "packet_id": packet_id,
        "packet_size": packet_size,
        "packet_time": packet_time,
        "orientation": orientation
    }


# 14. Bidirectional packet aggregation

def update_flow_record(flow, packet):
    """Update an existing flow using packet metadata."""

    # Validate before modifying the flow

    validated_packet = validate_flow_packet(
        flow,
        packet
    )

    packet_id = validated_packet["packet_id"]

    packet_size = validated_packet["packet_size"]

    packet_time = validated_packet["packet_time"]

    orientation = validated_packet["orientation"]

    # Prepare the normalized timestamp

    normalized_timestamp = format_timestamp(
        packet_time
    )

    # Validate TCP flags before modifying counters

    flags = (
        parse_tcp_flags(
            packet.get("tcp_flags")
        )
        if flow["protocol"] == "TCP"
        else set()
    )

    # Update total packet and byte counters

    flow["packet_count"] += 1

    flow["total_bytes"] += packet_size

    # Update directional counters

    if orientation == "Forward":

        flow["forward_packets"] += 1

        flow["forward_bytes"] += packet_size

    else:

        flow["reverse_packets"] += 1

        flow["reverse_bytes"] += packet_size

    # Update minimum packet size

    if (
        flow["minimum_packet_size"] is None
        or packet_size < flow["minimum_packet_size"]
    ):

        flow["minimum_packet_size"] = packet_size

    # Update maximum packet size

    if (
        flow["maximum_packet_size"] is None
        or packet_size > flow["maximum_packet_size"]
    ):

        flow["maximum_packet_size"] = packet_size

    # Update most recently observed packet

    flow["last_packet_id"] = packet_id

    flow["last_seen"] = normalized_timestamp

    # Update derived flow statistics

    update_flow_statistics(flow)

    # Process TCP-specific information

    if flow["protocol"] == "TCP":

        update_tcp_flag_counts(
            flow,
            flags,
            orientation
        )

        update_tcp_lifecycle(
            flow,
            flags,
            orientation,
            packet_time
        )

    # Return the updated flow

    return flow


# 15. TCP flag parsing

def parse_tcp_flags(value):
    """Return recognized TCP flag letters."""

    if value is None:

        return set()

    if not isinstance(value, str):

        raise ValueError(
            "TCP flags must be a string or None."
        )

    return (
        set(value.upper())
        & TCP_FLAG_NAMES.keys()
    )


# 16. TCP flag aggregation

def update_tcp_flag_counts(
    flow,
    flags,
    orientation
):
    """Update total and directional TCP flag counters."""

    directional = flow[
        "forward_tcp_flag_counts"
        if orientation == "Forward"
        else "reverse_tcp_flag_counts"
    ]

    for flag in flags:

        name = TCP_FLAG_NAMES[flag]

        flow["tcp_flag_counts"][name] += 1

        directional[name] += 1


# 17. Flow termination

def close_flow(
    flow,
    state,
    reason,
    closed_at
):
    """Record the termination of an observed flow."""

    if flow["state"] != "Active":

        raise ValueError(
            "Flow is already inactive."
        )

    timestamp = parse_timestamp(
        closed_at
    )

    if timestamp < parse_timestamp(
        flow["last_seen"]
    ):

        raise ValueError(
            "Closure precedes the last packet."
        )

    flow["state"] = state

    flow["expiration_reason"] = reason

    flow["closed_at"] = format_timestamp(
        timestamp
    )


# 18. Observed TCP lifecycle

def update_tcp_lifecycle(
    flow,
    flags,
    orientation,
    packet_time
):
    """Track observed TCP termination patterns."""

    # TCP reset handling

    if "R" in flags:

        flow["tcp_reset_seen"] = True

        close_flow(
            flow,
            "TCP Reset",
            "RST observed",
            packet_time
        )

        return

    # Identify current and opposite directions

    side = (
        "forward"
        if orientation == "Forward"
        else "reverse"
    )

    opposite = (
        "reverse"
        if side == "forward"
        else "forward"
    )

    # Track observed acknowledgements after FIN

    if (
        "A" in flags
        and flow[f"{opposite}_fin_seen"]
    ):

        flow[
            f"{opposite}_fin_ack_observed"
        ] = True

    # Track FIN activity

    if "F" in flags:

        flow[f"{side}_fin_seen"] = True

    # Check observed bidirectional termination

    if all(
        flow[field]
        for field in (
            "forward_fin_seen",
            "reverse_fin_seen",
            "forward_fin_ack_observed",
            "reverse_fin_ack_observed"
        )
    ):

        close_flow(
            flow,
            "TCP Closed",
            "Bidirectional FIN/ACK pattern observed",
            packet_time
        )


# 19. Flow timing calculations

def get_flow_idle_seconds(
    flow,
    reference_time
):
    """Calculate elapsed time since the last observed packet."""

    reference = parse_timestamp(
        reference_time
    )

    last_seen = parse_timestamp(
        flow["last_seen"]
    )

    if reference < last_seen:

        raise ValueError(
            "Reference time precedes the last observed packet."
        )

    idle_seconds = (
        reference - last_seen
    ).total_seconds()

    return idle_seconds


def get_flow_age_seconds(
    flow,
    reference_time
):
    """Calculate elapsed time since the flow was created."""

    reference = parse_timestamp(
        reference_time
    )

    first_seen = parse_timestamp(
        flow["first_seen"]
    )

    if reference < first_seen:

        raise ValueError(
            "Reference time precedes the first observed packet."
        )

    age_seconds = (
        reference - first_seen
    ).total_seconds()

    return age_seconds


# 20. Flow expiration evaluation

def get_flow_expiration(
    flow,
    reference_time
):
    """Determine whether an active flow has reached a timeout."""

    # Inactive flows do not require further expiration

    if flow["state"] != "Active":

        return None

    # Normalize the reference timestamp

    reference = parse_timestamp(
        reference_time
    )

    first_seen = parse_timestamp(
        flow["first_seen"]
    )

    last_seen = parse_timestamp(
        flow["last_seen"]
    )

    # Validate chronological evaluation

    if reference < last_seen:

        raise ValueError(
            "Reference time precedes the last observed packet."
        )

    # Calculate the idle timeout deadline

    idle_deadline = last_seen + timedelta(
        seconds=flow["idle_timeout_seconds"]
    )

    # Calculate the active timeout deadline

    active_deadline = first_seen + timedelta(
        seconds=flow["active_timeout_seconds"]
    )

    # Select the earliest expiration deadline

    if active_deadline <= idle_deadline:

        expiration_deadline = active_deadline

        expiration_state = "Active Expired"

        expiration_reason = (
            "Active timeout reached"
        )

    else:

        expiration_deadline = idle_deadline

        expiration_state = "Idle Expired"

        expiration_reason = (
            "Idle timeout reached"
        )

    # The flow has not yet reached its deadline

    if reference < expiration_deadline:

        return None

    # Return expiration information without modifying the flow

    return {
        "state": expiration_state,

        "expiration_reason": expiration_reason,

        "closed_at": format_timestamp(
            expiration_deadline
        )
    }


# 21. Flow expiration management

def expire_flow_if_needed(
    flow,
    reference_time
):
    """Expire an active flow when its timeout is reached."""

    expiration = get_flow_expiration(
        flow,
        reference_time
    )

    # No expiration is required

    if expiration is None:

        return False

    # Close the flow using its calculated deadline

    close_flow(
        flow,
        expiration["state"],
        expiration["expiration_reason"],
        expiration["closed_at"]
    )

    return True


# 22. Flow statistics and traffic rate calculations

def get_flow_duration(flow):
    """Calculate the duration of observed flow traffic."""

    first_seen = parse_timestamp(
        flow["first_seen"]
    )

    last_seen = parse_timestamp(
        flow["last_seen"]
    )

    # Prevent invalid negative durations

    if last_seen < first_seen:

        raise ValueError(
            "Last observed packet precedes the first packet."
        )

    duration_seconds = (
        last_seen - first_seen
    ).total_seconds()

    return duration_seconds


def update_flow_statistics(flow):
    """Calculate derived flow statistics and traffic rates."""

    # Retrieve the current flow measurements

    packet_count = flow["packet_count"]

    total_bytes = flow["total_bytes"]

    duration_seconds = get_flow_duration(flow)

    # Validate packet and byte counters

    if (
        type(packet_count) is not int
        or packet_count < 0
    ):

        raise ValueError(
            "Flow packet count must be a non-negative integer."
        )

    if not is_valid_packet_size(total_bytes):

        raise ValueError(
            "Flow byte count must be a non-negative integer."
        )

    # Calculate average packet size

    if packet_count > 0:

        average_packet_size = (
            total_bytes / packet_count
        )

    else:

        average_packet_size = 0.0

    # Calculate traffic rates

    if duration_seconds > 0 and packet_count > 0:

        packets_per_second = (
            packet_count / duration_seconds
        )

        bytes_per_second = (
            total_bytes / duration_seconds
        )

        bits_per_second = (
            total_bytes * 8 / duration_seconds
        )

    else:

        # Rates cannot be calculated for zero-duration flows

        packets_per_second = 0.0

        bytes_per_second = 0.0

        bits_per_second = 0.0

    # Store the calculated statistics

    flow["duration_seconds"] = round(
        duration_seconds,
        6
    )

    flow["average_packet_size"] = round(
        average_packet_size,
        2
    )

    flow["packets_per_second"] = round(
        packets_per_second,
        2
    )

    flow["bytes_per_second"] = round(
        bytes_per_second,
        2
    )

    flow["bits_per_second"] = round(
        bits_per_second,
        2
    )

    return flow


# 23. Flow analysis parameter validation

def validate_flow_window(
    start_time,
    end_time
):
    """Validate the requested flow analysis period."""

    start_time = parse_timestamp(
        start_time
    )

    end_time = parse_timestamp(
        end_time
    )

    # Validate chronological order

    if start_time >= end_time:

        raise ValueError(
            "Start time must be earlier than end time."
        )

    # Calculate the requested analysis duration

    duration_seconds = (
        end_time - start_time
    ).total_seconds()

    # Enforce the maximum analysis window

    if duration_seconds > FLOW_MAX_WINDOW_SECONDS:

        raise ValueError(
            f"Flow analysis window cannot exceed "
            f"{FLOW_MAX_WINDOW_SECONDS} seconds."
        )

    return duration_seconds


def resolve_flow_window(
    start_time=None,
    end_time=None
):
    """Resolve default or custom flow analysis timestamps."""

    # Determine the end of the analysis window

    if end_time is None:

        end_time = datetime.now(
            timezone.utc
        )

    else:

        end_time = parse_timestamp(
            end_time
        )

    # Determine the start of the analysis window

    if start_time is None:

        start_time = end_time - timedelta(
            seconds=FLOW_DEFAULT_WINDOW_SECONDS
        )

    else:

        start_time = parse_timestamp(
            start_time
        )

    # Validate the resolved analysis period

    validate_flow_window(
        start_time,
        end_time
    )

    return (
        start_time,
        end_time
    )


def validate_flow_result_limit(
    limit=FLOW_DEFAULT_RESULT_LIMIT
):
    """Validate the maximum number of returned flow records."""

    # Reject invalid data types

    if type(limit) is not int:

        raise ValueError(
            "Flow result limit must be an integer."
        )

    # Enforce the supported result range

    if not (
        1 <= limit <= FLOW_MAX_RESULT_LIMIT
    ):

        raise ValueError(
            f"Flow result limit must be between "
            f"1 and {FLOW_MAX_RESULT_LIMIT}."
        )

    return limit



# 24. Flow database packet retrieval

def get_flow_packet_candidates(
    connection,
    start_time,
    end_time
):
    """Retrieve candidate packets using the timestamp index."""

    start_time = parse_timestamp(
        start_time
    )

    end_time = parse_timestamp(
        end_time
    )

    validate_flow_window(
        start_time,
        end_time
    )

    # Create broad timestamp boundaries for indexed retrieval

    lower_bound = start_time.strftime(
        "%Y-%m-%dT%H:%M:%S"
    )

    upper_bound = (
        end_time.replace(microsecond=0)
        + timedelta(seconds=1)
    ).strftime(
        "%Y-%m-%dT%H:%M:%S"
    )

    # Retrieve complete packet metadata

    query = """
        SELECT
            id,
            timestamp,
            source_ip,
            destination_ip,
            protocol,
            source_port,
            destination_port,
            packet_size,
            tcp_flags,
            icmp_type,
            icmp_code
        FROM packets
        WHERE timestamp >= ?
        AND timestamp < ?
        ORDER BY timestamp ASC, id ASC
    """

    return connection.execute(
        query,
        (
            lower_bound,
            upper_bound
        )
    )


def get_flow_window_packets(
    start_time=None,
    end_time=None
):
    """Retrieve validated packets within an exact analysis window."""

    # Resolve and validate the requested analysis window

    start_time, end_time = resolve_flow_window(
        start_time,
        end_time
    )

    # Initialize retrieval statistics

    candidate_packets = 0

    invalid_candidate_timestamps = 0

    outside_window_packets = 0

    packets = []

    # Retrieve candidate packets from SQLite

    with closing(
        db_manager.get_connection()
    ) as connection:

        rows = get_flow_packet_candidates(
            connection,
            start_time,
            end_time
        )

        for row in rows:

            candidate_packets += 1

            packet = dict(row)

            # Validate and normalize the packet timestamp

            try:

                packet_time = parse_timestamp(
                    packet["timestamp"]
                )

            except ValueError:

                invalid_candidate_timestamps += 1

                continue

            # Enforce exact half-open window boundaries

            if not (
                start_time <= packet_time < end_time
            ):

                outside_window_packets += 1

                continue

            # Normalize the timestamp to UTC

            packet["timestamp"] = format_timestamp(
                packet_time
            )

            # Retain the parsed timestamp for chronological sorting

            packets.append(
                (
                    packet_time,
                    packet["id"],
                    packet
                )
            )

    # Ensure deterministic chronological packet ordering

    packets.sort(
        key=lambda item: (
            item[0],
            item[1]
        )
    )

    # Extract packet records from the sorting tuples

    ordered_packets = [
        item[2]
        for item in packets
    ]

    # Return structured retrieval results

    return {
        "timezone": "UTC",

        "window_start": format_timestamp(
            start_time
        ),

        "window_end": format_timestamp(
            end_time
        ),

        "window_duration_seconds": (
            end_time - start_time
        ).total_seconds(),

        "candidate_packets": candidate_packets,

        "invalid_candidate_timestamps": (
            invalid_candidate_timestamps
        ),

        "outside_window_packets": (
            outside_window_packets
        ),

        "total_packets": len(
            ordered_packets
        ),

        "packets": ordered_packets
    }



# 25. Automatic flow reconstruction

def validate_flow_packet_metadata(packet):
    """Determine whether a packet is eligible for flow analysis."""

    # Validate the packet structure

    if not isinstance(packet, dict):

        return {
            "eligible": False,
            "reason": "Invalid packet metadata"
        }

    # Verify the required metadata fields

    required_fields = (
        "id",
        "timestamp",
        "source_ip",
        "destination_ip",
        "protocol",
        "source_port",
        "destination_port",
        "packet_size"
    )

    if any(
        field not in packet
        for field in required_fields
    ):

        return {
            "eligible": False,
            "reason": "Missing required metadata"
        }

    # Validate the protocol

    if (
        not isinstance(packet["protocol"], str)
        or not packet["protocol"]
    ):

        return {
            "eligible": False,
            "reason": "Invalid protocol"
        }

    if packet["protocol"] not in FLOW_SUPPORTED_PROTOCOLS:

        return {
            "eligible": False,
            "reason": "Unsupported protocol"
        }

    # Validate the packet ID

    if (
        type(packet["id"]) is not int
        or packet["id"] <= 0
    ):

        return {
            "eligible": False,
            "reason": "Invalid packet ID"
        }

    # Validate the packet size

    if not is_valid_packet_size(
        packet["packet_size"]
    ):

        return {
            "eligible": False,
            "reason": "Invalid packet size"
        }

    # Validate the timestamp

    try:

        packet_time = parse_timestamp(
            packet["timestamp"]
        )

    except ValueError:

        return {
            "eligible": False,
            "reason": "Invalid packet timestamp"
        }

    # Validate network endpoints and generate the flow key

    flow_key = create_flow_key(packet)

    if flow_key is None:

        return {
            "eligible": False,
            "reason": "Invalid flow endpoints"
        }

    # Validate TCP flag metadata

    if packet["protocol"] == "TCP":

        try:

            parse_tcp_flags(
                packet.get("tcp_flags")
            )

        except ValueError:

            return {
                "eligible": False,
                "reason": "Invalid TCP flags"
            }

    # Return validated packet information

    return {
        "eligible": True,
        "reason": None,
        "flow_key": flow_key,
        "packet_time": packet_time
    }


def create_flow_processing_state():
    """Initialize independent flow processing records."""

    return {

        # Flow collections

        "active_flows": {},

        "completed_flows": [],

        # Packet processing counters

        "total_packets": 0,

        "analyzed_packets": 0,

        "excluded_packets": 0,

        "unsupported_packets": 0,

        "invalid_packets": 0,

        # Traffic volume

        "analyzed_bytes": 0,

        # Packet exclusion reasons

        "exclusion_reasons": {},

        # Chronological processing information

        "last_packet_time": None,

        "last_packet_id": None,

        "last_lifecycle_time": None
    }


def process_flow_packet(state, packet):
    """Automatically assign a packet to its corresponding flow."""

    # Validate packet eligibility

    validation = validate_flow_packet_metadata(
        packet
    )

    # Handle unsupported or invalid packets

    if not validation["eligible"]:

        reason = validation["reason"]

        state["total_packets"] += 1

        state["excluded_packets"] += 1

        if reason == "Unsupported protocol":

            state["unsupported_packets"] += 1

        else:

            state["invalid_packets"] += 1

        reasons = state["exclusion_reasons"]

        reasons[reason] = (
            reasons.get(reason, 0) + 1
        )

        return False

    # Retrieve validated packet information

    flow_key = validation["flow_key"]

    packet_time = validation["packet_time"]

    packet_id = packet["id"]

    # Enforce chronological packet processing

    if state["last_packet_time"] is not None:

        previous_order = (
            state["last_packet_time"],
            state["last_packet_id"]
        )

        current_order = (
            packet_time,
            packet_id
        )

        if current_order <= previous_order:

            raise ValueError(
                "Packets must be processed in chronological order "
                "without duplicate timestamp and ID pairs."
            )

    # Prevent packet processing behind the lifecycle watermark

    if state["last_lifecycle_time"] is not None:

        if packet_time < state["last_lifecycle_time"]:

            raise ValueError(
                "Packet timestamp cannot precede "
                "the lifecycle watermark."
            )

    # Automatically expire all active flows

    expire_active_flows(
        state,
        packet_time
    )

    # Find an existing active flow after expiration

    active_flows = state["active_flows"]

    flow = active_flows.get(
        flow_key
    )

    # Create a new flow when necessary

    if flow is None:

        flow = create_flow_record(
            packet
        )

        active_flows[flow_key] = flow

    # Aggregate the packet into its corresponding flow

    update_flow_record(
        flow,
        packet
    )

    # Move terminated TCP flows to completed records

    if flow["state"] != "Active":

        state["completed_flows"].append(
            flow
        )

        del active_flows[flow_key]

    # Update processing counters

    state["total_packets"] += 1

    state["analyzed_packets"] += 1

    state["analyzed_bytes"] += (
        packet["packet_size"]
    )

    # Record the most recently processed packet

    state["last_packet_time"] = packet_time

    state["last_packet_id"] = packet_id

    return True


def reconstruct_flows(packets):
    """Reconstruct network flows from ordered packet metadata."""

    # Initialize independent processing state

    state = create_flow_processing_state()

    # Process each packet automatically

    for packet in packets:

        process_flow_packet(
            state,
            packet
        )

    # Return the reconstructed flows and processing counters

    return state



# 26. Global flow expiration

def expire_active_flows(
    state,
    reference_time
):
    """Expire all active flows that have reached their deadlines."""

    # Normalize the reference timestamp

    reference_time = parse_timestamp(
        reference_time
    )

    # Prevent lifecycle processing from moving backwards

    if state["last_packet_time"] is not None:

        if reference_time < state["last_packet_time"]:

            raise ValueError(
                "Expiration reference time cannot precede "
                "the last processed packet."
            )

    # Prevent expiration behind the lifecycle watermark

    if state["last_lifecycle_time"] is not None:

        if reference_time < state["last_lifecycle_time"]:

            raise ValueError(
                "Expiration reference time cannot precede "
                "the lifecycle watermark."
            )

    # Retrieve active flow records

    active_flows = state["active_flows"]

    expired_flows = []

    # Identify expired flows before modifying the collection

    for flow_key, flow in active_flows.items():

        expiration = get_flow_expiration(
            flow,
            reference_time
        )

        if expiration is not None:

            expired_flows.append(
                (
                    flow_key,
                    expiration
                )
            )

    # Sort expired flows by their actual expiration deadlines

    expired_flows.sort(
        key=lambda item: (
            parse_timestamp(
                item[1]["closed_at"]
            ),
            active_flows[item[0]]["flow_id"]
        )
    )

    # Finalize expired flows

    for flow_key, expiration in expired_flows:

        flow = active_flows[flow_key]

        close_flow(
            flow,
            expiration["state"],
            expiration["expiration_reason"],
            expiration["closed_at"]
        )

        # Move the flow into completed records

        state["completed_flows"].append(
            flow
        )

        # Remove the expired active flow

        del active_flows[flow_key]

    # Record the latest evaluated lifecycle reference time

    state["last_lifecycle_time"] = reference_time

    # Return the number of expired flows

    return len(expired_flows)



# 27. Analysis window finalization

def finalize_flow_window(
    state,
    end_time
):
    """Evaluate remaining active flows at the analysis window boundary."""

    # Normalize the analysis ending timestamp

    end_time = parse_timestamp(
        end_time
    )

    # Prevent finalization before the latest analyzed packet

    if state["last_packet_time"] is not None:

        if end_time <= state["last_packet_time"]:

            raise ValueError(
                "Analysis window end must be later than "
                "the last analyzed packet."
            )

    # Evaluate all remaining active flows

    expired_count = expire_active_flows(
        state,
        end_time
    )

    # Return finalization statistics

    return {
        "window_end": format_timestamp(
            end_time
        ),

        "expired_during_finalization": expired_count,

        "active_flows": len(
            state["active_flows"]
        ),

        "completed_flows": len(
            state["completed_flows"]
        ),

        "total_flows": (
            len(state["active_flows"])
            + len(state["completed_flows"])
        )
    }



# 28. Flow collection and consistency validation

def collect_flow_records(state):
    """Collect active and completed network flow records."""

    active_records = list(
        state["active_flows"].values()
    )

    completed_records = list(
        state["completed_flows"]
    )

    return active_records + completed_records


def validate_flow_consistency(state):
    """Validate reconstructed flow records and traffic accounting."""

    # Collect all reconstructed flows

    flows = collect_flow_records(
        state
    )

    # Validate processing counters

    counter_names = (
        "total_packets",
        "analyzed_packets",
        "excluded_packets",
        "unsupported_packets",
        "invalid_packets",
        "analyzed_bytes"
    )

    for counter_name in counter_names:

        value = state[counter_name]

        if type(value) is not int or value < 0:

            raise ValueError(
                f"Invalid processing counter: {counter_name}"
            )

    # Validate overall packet accounting

    if state["total_packets"] != (
        state["analyzed_packets"]
        + state["excluded_packets"]
    ):

        raise ValueError(
            "Total packet accounting mismatch."
        )

    # Validate exclusion accounting

    if state["excluded_packets"] != (
        state["unsupported_packets"]
        + state["invalid_packets"]
    ):

        raise ValueError(
            "Excluded packet accounting mismatch."
        )

    # Validate individual exclusion counters

    for count in state["exclusion_reasons"].values():

        if type(count) is not int or count < 0:

            raise ValueError(
                "Invalid exclusion reason counter."
            )

    if sum(
        state["exclusion_reasons"].values()
    ) != state["excluded_packets"]:

        raise ValueError(
            "Exclusion reason accounting mismatch."
        )

    # Validate active flow collection

    for flow_key, flow in state["active_flows"].items():

        if flow["state"] != "Active":

            raise ValueError(
                "Non-active flow found in active collection."
            )

        if flow["flow_key"] != flow_key:

            raise ValueError(
                "Active flow key mismatch."
            )

        if flow["closed_at"] is not None:

            raise ValueError(
                "Active flow contains a closing timestamp."
            )

    # Validate completed flow collection

    completed_states = (
        "Idle Expired",
        "Active Expired",
        "TCP Closed",
        "TCP Reset"
    )

    for flow in state["completed_flows"]:

        if flow["state"] not in completed_states:

            raise ValueError(
                "Invalid completed flow state."
            )

        if flow["closed_at"] is None:

            raise ValueError(
                "Completed flow is missing a closing timestamp."
            )

    # Track unique flow identifiers

    flow_ids = set()

    total_flow_packets = 0

    total_flow_bytes = 0

    # Validate each individual flow

    for flow in flows:

        flow_id = flow["flow_id"]

        if flow_id in flow_ids:

            raise ValueError(
                "Duplicate flow identifier detected."
            )

        flow_ids.add(
            flow_id
        )

        # Validate packet and byte counters

        flow_counter_names = (
            "packet_count",
            "forward_packets",
            "reverse_packets",
            "total_bytes",
            "forward_bytes",
            "reverse_bytes"
        )

        for counter_name in flow_counter_names:

            value = flow[counter_name]

            if type(value) is not int or value < 0:

                raise ValueError(
                    f"Invalid flow counter: {counter_name}"
                )

        if flow["packet_count"] == 0:

            raise ValueError(
                "Empty reconstructed flow detected."
            )

        # Validate directional packet accounting

        if flow["packet_count"] != (
            flow["forward_packets"]
            + flow["reverse_packets"]
        ):

            raise ValueError(
                "Directional packet accounting mismatch."
            )

        # Validate directional byte accounting

        if flow["total_bytes"] != (
            flow["forward_bytes"]
            + flow["reverse_bytes"]
        ):

            raise ValueError(
                "Directional byte accounting mismatch."
            )

        # Validate chronological flow information

        first_seen = parse_timestamp(
            flow["first_seen"]
        )

        last_seen = parse_timestamp(
            flow["last_seen"]
        )

        if last_seen < first_seen:

            raise ValueError(
                "Invalid flow timestamp ordering."
            )

        if flow["closed_at"] is not None:

            closed_at = parse_timestamp(
                flow["closed_at"]
            )

            if closed_at < last_seen:

                raise ValueError(
                    "Flow closed before its last observed packet."
                )

        # Aggregate verified packet and byte totals

        total_flow_packets += flow["packet_count"]

        total_flow_bytes += flow["total_bytes"]

    # Compare reconstructed packets against processing counters

    if total_flow_packets != state["analyzed_packets"]:

        raise ValueError(
            "Reconstructed packet accounting mismatch."
        )

    # Compare reconstructed bytes against processing counters

    if total_flow_bytes != state["analyzed_bytes"]:

        raise ValueError(
            "Reconstructed byte accounting mismatch."
        )

    # Return consistency verification results

    return {
        "consistent": True,

        "total_flows": len(flows),

        "active_flows": len(
            state["active_flows"]
        ),

        "completed_flows": len(
            state["completed_flows"]
        ),

        "verified_packets": total_flow_packets,

        "verified_bytes": total_flow_bytes
    }



# 29. Overall flow statistics

def calculate_percentage(value, total):
    """Calculate a percentage with safe zero handling."""

    if total == 0:
        return 0.0

    return round((value / total) * 100, 2)


def get_overall_flow_statistics(state):
    """Calculate aggregate statistics for reconstructed network flows."""

    # Validate reconstructed flow consistency

    consistency = validate_flow_consistency(state)

    flows = collect_flow_records(state)

    total_flows = consistency["total_flows"]
    active_flows = consistency["active_flows"]
    completed_flows = consistency["completed_flows"]

    total_packets = state["total_packets"]
    analyzed_packets = state["analyzed_packets"]
    analyzed_bytes = state["analyzed_bytes"]

    # Count unique flow keys

    unique_flow_keys = len({
        flow["flow_key"]
        for flow in flows
    })

    # Calculate directional traffic totals

    forward_packets = sum(
        flow["forward_packets"]
        for flow in flows
    )

    reverse_packets = sum(
        flow["reverse_packets"]
        for flow in flows
    )

    forward_bytes = sum(
        flow["forward_bytes"]
        for flow in flows
    )

    reverse_bytes = sum(
        flow["reverse_bytes"]
        for flow in flows
    )

    # Collect flow durations and sizes

    durations = [
        get_flow_duration(flow)
        for flow in flows
    ]

    packet_counts = [
        flow["packet_count"]
        for flow in flows
    ]

    byte_counts = [
        flow["total_bytes"]
        for flow in flows
    ]

    # Classify flow activity

    single_packet_flows = sum(
        1 for flow in flows
        if flow["packet_count"] == 1
    )

    multi_packet_flows = (
        total_flows - single_packet_flows
    )

    bidirectional_flows = sum(
        1 for flow in flows
        if (
            flow["forward_packets"] > 0
            and flow["reverse_packets"] > 0
        )
    )

    unidirectional_flows = (
        total_flows - bidirectional_flows
    )

    # Calculate average values

    average_packets_per_flow = (
        round(analyzed_packets / total_flows, 2)
        if total_flows > 0
        else 0.0
    )

    average_bytes_per_flow = (
        round(analyzed_bytes / total_flows, 2)
        if total_flows > 0
        else 0.0
    )

    average_flow_duration = (
        round(sum(durations) / total_flows, 6)
        if total_flows > 0
        else 0.0
    )

    # Return structured aggregate statistics

    return {

        "total_flows": total_flows,

        "unique_flow_keys": unique_flow_keys,

        "active_flows": active_flows,

        "completed_flows": completed_flows,

        "active_flow_percentage": calculate_percentage(
            active_flows, total_flows
        ),

        "completed_flow_percentage": calculate_percentage(
            completed_flows, total_flows
        ),

        "total_packets": total_packets,

        "analyzed_packets": analyzed_packets,

        "excluded_packets": state["excluded_packets"],

        "unsupported_packets": state["unsupported_packets"],

        "invalid_packets": state["invalid_packets"],

        "analysis_coverage_percentage": calculate_percentage(
            analyzed_packets, total_packets
        ),

        "analyzed_bytes": analyzed_bytes,

        "forward_packets": forward_packets,

        "reverse_packets": reverse_packets,

        "forward_bytes": forward_bytes,

        "reverse_bytes": reverse_bytes,

        "forward_packet_percentage": calculate_percentage(
            forward_packets, analyzed_packets
        ),

        "reverse_packet_percentage": calculate_percentage(
            reverse_packets, analyzed_packets
        ),

        "forward_byte_percentage": calculate_percentage(
            forward_bytes, analyzed_bytes
        ),

        "reverse_byte_percentage": calculate_percentage(
            reverse_bytes, analyzed_bytes
        ),

        "average_packets_per_flow": average_packets_per_flow,

        "minimum_packets_per_flow": min(
            packet_counts, default=0
        ),

        "maximum_packets_per_flow": max(
            packet_counts, default=0
        ),

        "average_bytes_per_flow": average_bytes_per_flow,

        "minimum_bytes_per_flow": min(
            byte_counts, default=0
        ),

        "maximum_bytes_per_flow": max(
            byte_counts, default=0
        ),

        "minimum_flow_duration_seconds": round(
            min(durations, default=0.0), 6
        ),

        "maximum_flow_duration_seconds": round(
            max(durations, default=0.0), 6
        ),

        "average_flow_duration_seconds": average_flow_duration,

        "single_packet_flows": single_packet_flows,

        "multi_packet_flows": multi_packet_flows,

        "bidirectional_flows": bidirectional_flows,

        "unidirectional_flows": unidirectional_flows,

        "single_packet_flow_percentage": calculate_percentage(
            single_packet_flows, total_flows
        ),

        "multi_packet_flow_percentage": calculate_percentage(
            multi_packet_flows, total_flows
        ),

        "bidirectional_flow_percentage": calculate_percentage(
            bidirectional_flows, total_flows
        ),

        "unidirectional_flow_percentage": calculate_percentage(
            unidirectional_flows, total_flows
        )
    }



# 30. Protocol and lifecycle distribution

def create_flow_distribution_record(category):
    """Create an initial flow distribution record."""

    return {
        "category": category,
        "flow_count": 0,
        "packet_count": 0,
        "total_bytes": 0,
        "active_flows": 0,
        "completed_flows": 0,
        "bidirectional_flows": 0,
        "unidirectional_flows": 0,
        "single_packet_flows": 0,
        "total_duration_seconds": 0.0
    }


def get_flow_distribution(state, group_by):
    """Group reconstructed flows by protocol or lifecycle state."""

    # Validate the requested grouping field

    if group_by not in ("protocol", "state"):

        raise ValueError(
            "Flow distribution must group by protocol or state."
        )

    # Validate processing consistency

    consistency = validate_flow_consistency(state)

    flows = collect_flow_records(state)

    total_flows = consistency["total_flows"]

    total_packets = consistency["verified_packets"]

    total_bytes = consistency["verified_bytes"]

    distribution = {}

    # Group individual flow records

    for flow in flows:

        category = flow[group_by]

        if category not in distribution:

            distribution[category] = (
                create_flow_distribution_record(category)
            )

        record = distribution[category]

        record["flow_count"] += 1

        record["packet_count"] += flow["packet_count"]

        record["total_bytes"] += flow["total_bytes"]

        record["total_duration_seconds"] += (
            get_flow_duration(flow)
        )

        # Classify lifecycle state

        if flow["state"] == "Active":

            record["active_flows"] += 1

        else:

            record["completed_flows"] += 1

        # Classify communication direction

        if (
            flow["forward_packets"] > 0
            and flow["reverse_packets"] > 0
        ):

            record["bidirectional_flows"] += 1

        else:

            record["unidirectional_flows"] += 1

        # Identify single-packet flows

        if flow["packet_count"] == 1:

            record["single_packet_flows"] += 1

    # Calculate statistics for each category

    for record in distribution.values():

        flow_count = record["flow_count"]

        record["flow_percentage"] = calculate_percentage(
            flow_count,
            total_flows
        )

        record["packet_percentage"] = calculate_percentage(
            record["packet_count"],
            total_packets
        )

        record["byte_percentage"] = calculate_percentage(
            record["total_bytes"],
            total_bytes
        )

        record["average_packets_per_flow"] = round(
            record["packet_count"] / flow_count,
            2
        )

        record["average_bytes_per_flow"] = round(
            record["total_bytes"] / flow_count,
            2
        )

        record["average_flow_duration_seconds"] = round(
            record["total_duration_seconds"] / flow_count,
            6
        )

        record["total_duration_seconds"] = round(
            record["total_duration_seconds"],
            6
        )

    # Sort categories by flow count

    records = sorted(
        distribution.values(),
        key=lambda record: (
            -record["flow_count"],
            record["category"]
        )
    )

    # Identify dominant categories

    dominant_by_flows = (
        records[0]["category"]
        if records
        else None
    )

    dominant_by_packets = (
        min(
            records,
            key=lambda record: (
                -record["packet_count"],
                record["category"]
            )
        )["category"]
        if records
        else None
    )

    dominant_by_bytes = (
        min(
            records,
            key=lambda record: (
                -record["total_bytes"],
                record["category"]
            )
        )["category"]
        if records
        else None
    )

    return {
        "group_by": group_by,
        "total_categories": len(records),
        "total_flows": total_flows,
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "dominant_by_flows": dominant_by_flows,
        "dominant_by_packets": dominant_by_packets,
        "dominant_by_bytes": dominant_by_bytes,
        "distribution": records
    }


def get_protocol_lifecycle_distribution(state):
    """Generate protocol and lifecycle flow distributions."""

    return {
        "protocol_distribution": get_flow_distribution(
            state,
            "protocol"
        ),

        "lifecycle_distribution": get_flow_distribution(
            state,
            "state"
        )
    }



# 31. Individual flow ranking

from config.settings import (
    FLOW_DEFAULT_RANKING_LIMIT,
    FLOW_MAX_RANKING_LIMIT,
    FLOW_RANKING_FIELDS,
    FLOW_RATE_RANKING_FIELDS
)


def validate_flow_ranking_field(ranking_field):
    """Validate the requested flow ranking property."""

    if (
        not isinstance(ranking_field, str)
        or ranking_field not in FLOW_RANKING_FIELDS
    ):

        raise ValueError(
            "Unsupported flow ranking field."
        )

    return ranking_field


def validate_flow_ranking_limit(
    limit=FLOW_DEFAULT_RANKING_LIMIT
):
    """Validate the maximum number of ranked flows."""

    if (
        type(limit) is not int
        or limit < 1
        or limit > FLOW_MAX_RANKING_LIMIT
    ):

        raise ValueError(
            "Ranking limit must be an integer between "
            f"1 and {FLOW_MAX_RANKING_LIMIT}."
        )

    return limit


def create_ranked_flow_record(
    flow,
    rank,
    ranking_field
):
    """Create a summarized record for a ranked flow."""

    return {
        "rank": rank,

        "flow_id": flow["flow_id"],

        "ranking_field": ranking_field,

        "ranking_value": flow[ranking_field],

        "protocol": flow["protocol"],

        "source_ip": flow["source_ip"],

        "destination_ip": flow["destination_ip"],

        "source_port": flow["source_port"],

        "destination_port": flow["destination_port"],

        "state": flow["state"],

        "first_seen": flow["first_seen"],

        "last_seen": flow["last_seen"],

        "duration_seconds": flow["duration_seconds"],

        "packet_count": flow["packet_count"],

        "total_bytes": flow["total_bytes"],

        "forward_packets": flow["forward_packets"],

        "reverse_packets": flow["reverse_packets"],

        "forward_bytes": flow["forward_bytes"],

        "reverse_bytes": flow["reverse_bytes"],

        "average_packet_size": flow["average_packet_size"],

        "packets_per_second": flow["packets_per_second"],

        "bytes_per_second": flow["bytes_per_second"],

        "bits_per_second": flow["bits_per_second"],

        "forward_traffic_direction": (
            flow["forward_traffic_direction"]
        ),

        "reverse_traffic_direction": (
            flow["reverse_traffic_direction"]
        )
    }


def rank_flows(
    state,
    ranking_field="total_bytes",
    limit=FLOW_DEFAULT_RANKING_LIMIT
):
    """Rank reconstructed flows by an observed characteristic."""

    # Validate ranking parameters

    ranking_field = validate_flow_ranking_field(
        ranking_field
    )

    limit = validate_flow_ranking_limit(limit)

    # Validate reconstructed flow consistency

    consistency = validate_flow_consistency(state)

    flows = collect_flow_records(state)

    # Identify eligible flows

    eligible_flows = []

    excluded_zero_duration_flows = 0

    for flow in flows:

        if (
            ranking_field in FLOW_RATE_RANKING_FIELDS
            and flow["duration_seconds"] <= 0
        ):

            excluded_zero_duration_flows += 1

            continue

        eligible_flows.append(flow)

    # Sort flows from highest to lowest ranking value

    sorted_flows = sorted(
        eligible_flows,
        key=lambda flow: (
            -flow[ranking_field],
            parse_timestamp(flow["first_seen"]),
            flow["flow_id"]
        )
    )

    # Apply ranking limit

    selected_flows = sorted_flows[:limit]

    # Create independent ranking records

    ranked_flows = []

    for rank, flow in enumerate(
        selected_flows,
        start=1
    ):

        ranked_flows.append(
            create_ranked_flow_record(
                flow,
                rank,
                ranking_field
            )
        )

    return {
        "ranking_field": ranking_field,

        "ranking_order": "descending",

        "ranking_limit": limit,

        "total_flows": consistency["total_flows"],

        "eligible_flows": len(eligible_flows),

        "excluded_zero_duration_flows": (
            excluded_zero_duration_flows
        ),

        "returned_flows": len(ranked_flows),

        "truncated": (
            len(eligible_flows) > limit
        ),

        "top_flow": (
            ranked_flows[0].copy()
            if ranked_flows
            else None
        ),

        "ranked_flows": ranked_flows
    }



# 32. Traffic characteristic summaries

def create_traffic_highlight(ranking):
    """Extract the leading flow from a traffic ranking."""

    top_flow = ranking["top_flow"]

    if top_flow is None:

        return None

    return {
        "flow_id": top_flow["flow_id"],

        "protocol": top_flow["protocol"],

        "source_ip": top_flow["source_ip"],

        "destination_ip": top_flow["destination_ip"],

        "source_port": top_flow["source_port"],

        "destination_port": top_flow["destination_port"],

        "state": top_flow["state"],

        "ranking_field": ranking["ranking_field"],

        "value": top_flow["ranking_value"],

        "packet_count": top_flow["packet_count"],

        "total_bytes": top_flow["total_bytes"],

        "duration_seconds": top_flow["duration_seconds"]
    }


def get_traffic_characteristics(
    state,
    limit=FLOW_DEFAULT_RANKING_LIMIT
):
    """Generate combined network flow traffic characteristics."""

    # Validate the ranking limit

    limit = validate_flow_ranking_limit(limit)

    # Validate reconstructed flow consistency

    consistency = validate_flow_consistency(state)

    flows = collect_flow_records(state)

    # Count flows with measurable observed durations

    positive_duration_flows = sum(
        1
        for flow in flows
        if flow["duration_seconds"] > 0
    )

    zero_duration_flows = (
        consistency["total_flows"]
        - positive_duration_flows
    )

    # Define understandable measurement names

    characteristic_fields = {
        "most_packet_heavy_flow": "packet_count",

        "largest_flow": "total_bytes",

        "longest_flow": "duration_seconds",

        "highest_packet_rate_flow": "packets_per_second",

        "highest_byte_rate_flow": "bytes_per_second",

        "highest_bit_rate_flow": "bits_per_second",

        "largest_average_packet_size_flow": (
            "average_packet_size"
        )
    }

    # Define measurement units

    measurement_units = {
        "packet_count": "packets",

        "total_bytes": "bytes",

        "duration_seconds": "seconds",

        "packets_per_second": "packets/second",

        "bytes_per_second": "bytes/second",

        "bits_per_second": "bits/second",

        "average_packet_size": "bytes/packet"
    }

    # Generate all supported rankings

    rankings = {
        field: rank_flows(
            state,
            ranking_field=field,
            limit=limit
        )

        for field in FLOW_RANKING_FIELDS
    }

    # Generate understandable traffic highlights

    highlights = {}

    for name, field in characteristic_fields.items():

        highlight = create_traffic_highlight(
            rankings[field]
        )

        if highlight is not None:

            highlight["unit"] = measurement_units[field]

        highlights[name] = highlight

    # Count available characteristics

    available_characteristics = sum(
        1
        for highlight in highlights.values()
        if highlight is not None
    )

    return {
        "total_flows": consistency["total_flows"],

        "positive_duration_flows": (
            positive_duration_flows
        ),

        "zero_duration_flows": zero_duration_flows,

        "ranking_limit": limit,

        "total_characteristics": len(
            characteristic_fields
        ),

        "available_characteristics": (
            available_characteristics
        ),

        "unavailable_characteristics": (
            len(characteristic_fields)
            - available_characteristics
        ),

        "highlights": highlights,

        "rankings": rankings
    }



# 33. Combined aggregate flow analysis

def get_aggregate_flow_analysis(
    state,
    ranking_limit=FLOW_DEFAULT_RANKING_LIMIT
):
    """Combine reconstructed flow analysis components."""

    # 1. Validate ranking configuration

    ranking_limit = validate_flow_ranking_limit(
        ranking_limit
    )

    # 2. Verify reconstructed flow consistency

    consistency = validate_flow_consistency(
        state
    )

    # 3. Generate overall flow statistics

    overall_statistics = get_overall_flow_statistics(
        state
    )

    # 4. Generate protocol and lifecycle distributions

    distributions = get_protocol_lifecycle_distribution(
        state
    )

    # 5. Generate traffic characteristics

    traffic_characteristics = get_traffic_characteristics(
        state,
        limit=ranking_limit
    )

    # 6. Combine analysis components

    return {
        "consistency": consistency,

        "overall_statistics": overall_statistics,

        "protocol_distribution": (
            distributions["protocol_distribution"]
        ),

        "lifecycle_distribution": (
            distributions["lifecycle_distribution"]
        ),

        "traffic_characteristics": (
            traffic_characteristics
        )
    }



# 34. Detailed flow record serialization

def serialize_flow_endpoint(endpoint):
    """Convert an internal endpoint into a structured record."""

    ip_address, port = endpoint

    return {
        "ip_address": ip_address,

        "port": port
    }


def serialize_flow_key(flow_key):
    """Convert a canonical flow key into structured output."""

    protocol, endpoint_a, endpoint_b = flow_key

    return {
        "protocol": protocol,

        "endpoint_a": serialize_flow_endpoint(
            endpoint_a
        ),

        "endpoint_b": serialize_flow_endpoint(
            endpoint_b
        )
    }


def serialize_flow_record(flow):
    """Create an independent JSON-compatible flow record."""

    # Copy the existing flow properties

    record = flow.copy()

    # Serialize the canonical flow key

    record["flow_key"] = serialize_flow_key(
        flow["flow_key"]
    )

    # Serialize the observed forward endpoints

    record["forward_source"] = serialize_flow_endpoint(
        flow["forward_source"]
    )

    record["forward_destination"] = (
        serialize_flow_endpoint(
            flow["forward_destination"]
        )
    )

    # Copy nested TCP flag dictionaries independently

    flag_fields = (
        "tcp_flag_counts",
        "forward_tcp_flag_counts",
        "reverse_tcp_flag_counts"
    )

    for field in flag_fields:

        record[field] = (
            flow[field].copy()
            if flow[field] is not None
            else None
        )

    # Identify whether observed traffic rates are measurable

    rate_available = (
        flow["duration_seconds"] > 0
    )

    record["rate_available"] = rate_available

    if not rate_available:

        record["packets_per_second"] = None

        record["bytes_per_second"] = None

        record["bits_per_second"] = None

    # Identify observed communication characteristics

    record["bidirectional"] = (
        flow["forward_packets"] > 0
        and flow["reverse_packets"] > 0
    )

    record["single_packet_flow"] = (
        flow["packet_count"] == 1
    )

    record["completed"] = (
        flow["state"] != "Active"
    )

    return record


def get_detailed_flow_records(
    state,
    limit=FLOW_DEFAULT_RESULT_LIMIT
):
    """Return sorted and serialized reconstructed flow records."""

    # Validate the requested result limit

    limit = validate_flow_result_limit(limit)

    # Verify reconstructed flow consistency

    consistency = validate_flow_consistency(state)

    flows = collect_flow_records(state)

    # Establish deterministic ordering

    sorted_flows = sorted(
        flows,
        key=lambda flow: (
            parse_timestamp(flow["first_seen"]),
            flow["flow_id"]
        )
    )

    # Select the requested number of detailed records

    selected_flows = sorted_flows[:limit]

    # Serialize selected flow records

    serialized_flows = [
        serialize_flow_record(flow)
        for flow in selected_flows
    ]

    return {
        "total_flows": consistency["total_flows"],

        "result_limit": limit,

        "returned_flows": len(serialized_flows),

        "omitted_flows": (
            consistency["total_flows"]
            - len(serialized_flows)
        ),

        "truncated": (
            consistency["total_flows"] > limit
        ),

        "sort_order": "first_seen_ascending",

        "flows": serialized_flows
    }



# 35. Main flow analysis entry point

def get_flow_analysis(
    start_time=None,
    end_time=None,
    limit=FLOW_DEFAULT_RESULT_LIMIT,
    ranking_limit=FLOW_DEFAULT_RANKING_LIMIT
):
    """Perform complete time-window network flow analysis."""

    # 1. Validate output configuration

    limit = validate_flow_result_limit(
        limit
    )

    ranking_limit = validate_flow_ranking_limit(
        ranking_limit
    )

    # 2. Resolve the requested analysis window

    start_time, end_time = resolve_flow_window(
        start_time,
        end_time
    )

    # 3. Retrieve packet metadata from the database

    retrieval = get_flow_window_packets(
        start_time,
        end_time
    )

    # 4. Reconstruct network flows

    state = reconstruct_flows(
        retrieval["packets"]
    )

    # 5. Evaluate flow lifecycle at the window boundary

    lifecycle = finalize_flow_window(
        state,
        end_time
    )

    # 6. Generate complete aggregate analysis

    aggregate = get_aggregate_flow_analysis(
        state,
        ranking_limit=ranking_limit
    )

    # 7. Generate detailed serialized flow records

    details = get_detailed_flow_records(
        state,
        limit=limit
    )

    # 8. Verify packet retrieval consistency

    if (
        retrieval["total_packets"]
        != state["total_packets"]
    ):

        raise RuntimeError(
            "Packet retrieval and flow processing "
            "counts are inconsistent."
        )

    # 9. Verify flow output consistency

    if not (
        lifecycle["total_flows"]
        == aggregate["consistency"]["total_flows"]
        == details["total_flows"]
    ):

        raise RuntimeError(
            "Flow lifecycle, aggregate analysis and "
            "detailed output counts are inconsistent."
        )

    # 10. Generate structured analysis output

    return {

        "metadata": {

            "analysis_type": "network_flow_analysis",

            "schema_version": "1.0",

            "generated_at": format_timestamp(
                datetime.now(timezone.utc)
            ),

            "timezone": "UTC",

            "window_start": retrieval["window_start"],

            "window_end": retrieval["window_end"],

            "window_duration_seconds": (
                retrieval["window_duration_seconds"]
            ),

            "window_boundary": "start_inclusive_end_exclusive",

            "result_limit": limit,

            "ranking_limit": ranking_limit,

            "supported_protocols": list(
                FLOW_SUPPORTED_PROTOCOLS
            ),

            "idle_timeouts_seconds": dict(
                FLOW_IDLE_TIMEOUTS
            ),

            "active_timeout_seconds": (
                FLOW_ACTIVE_TIMEOUT
            )
        },

        "packet_retrieval": {

            "candidate_packets": (
                retrieval["candidate_packets"]
            ),

            "invalid_candidate_timestamps": (
                retrieval["invalid_candidate_timestamps"]
            ),

            "outside_window_packets": (
                retrieval["outside_window_packets"]
            ),

            "retrieved_packets": (
                retrieval["total_packets"]
            )
        },

        "flow_processing": {

            "total_packets": state["total_packets"],

            "analyzed_packets": state["analyzed_packets"],

            "excluded_packets": state["excluded_packets"],

            "unsupported_packets": (
                state["unsupported_packets"]
            ),

            "invalid_packets": state["invalid_packets"],

            "analyzed_bytes": state["analyzed_bytes"],

            "exclusion_reasons": dict(
                state["exclusion_reasons"]
            )
        },

        "lifecycle_summary": lifecycle,

        "consistency": aggregate["consistency"],

        "overall_statistics": (
            aggregate["overall_statistics"]
        ),

        "protocol_distribution": (
            aggregate["protocol_distribution"]
        ),

        "lifecycle_distribution": (
            aggregate["lifecycle_distribution"]
        ),

        "traffic_characteristics": (
            aggregate["traffic_characteristics"]
        ),

        "detailed_flows": details
    }



# 36. Command-line interface

def create_flow_argument_parser():
    """Create the network flow analysis argument parser."""

    parser = argparse.ArgumentParser(
        description=(
            "Analyze captured network traffic and "
            "reconstruct observed network flows."
        )
    )

    parser.add_argument(
        "--start-time",

        type=str,

        default=None,

        help=(
            "Analysis start timestamp in ISO 8601 "
            "format with timezone information."
        )
    )

    parser.add_argument(
        "--end-time",

        type=str,

        default=None,

        help=(
            "Analysis end timestamp in ISO 8601 "
            "format with timezone information."
        )
    )

    parser.add_argument(
        "--limit",

        type=int,

        default=FLOW_DEFAULT_RESULT_LIMIT,

        help=(
            "Maximum detailed flow records to return "
            f"(default: {FLOW_DEFAULT_RESULT_LIMIT}, "
            f"maximum: {FLOW_MAX_RESULT_LIMIT})."
        )
    )

    parser.add_argument(
        "--ranking-limit",

        type=int,

        default=FLOW_DEFAULT_RANKING_LIMIT,

        help=(
            "Maximum results per flow ranking "
            f"(default: {FLOW_DEFAULT_RANKING_LIMIT}, "
            f"maximum: {FLOW_MAX_RANKING_LIMIT})."
        )
    )

    parser.add_argument(
        "--compact",

        action="store_true",

        help="Display compact JSON without indentation."
    )

    return parser


def display_flow_analysis(result, compact=False):
    """Display structured network flow analysis as JSON."""

    if compact:

        output = json.dumps(
            result,

            separators=(",", ":"),

            allow_nan=False
        )

    else:

        output = json.dumps(
            result,

            indent=4,

            allow_nan=False
        )

    print(output)


def main(argv=None):
    """Execute network flow analysis from the terminal."""

    parser = create_flow_argument_parser()

    arguments = parser.parse_args(argv)

    try:

        result = get_flow_analysis(
            start_time=arguments.start_time,

            end_time=arguments.end_time,

            limit=arguments.limit,

            ranking_limit=arguments.ranking_limit
        )

        display_flow_analysis(
            result,

            compact=arguments.compact
        )

    except ValueError as error:

        parser.error(str(error))

    except (sqlite3.Error, OSError, RuntimeError) as error:

        parser.exit(
            status=1,

            message=f"Flow analysis failed: {error}\\n"
        )

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
