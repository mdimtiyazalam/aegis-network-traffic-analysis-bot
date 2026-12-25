"""Build per-host behavior profiles from observed network traffic."""

import argparse
import json
import sqlite3

from collections import Counter
from ipaddress import ip_address

from analysis import flow_analysis as flow

from analysis.traffic_direction import (
    LOCAL_NETWORK,
    is_special_address
)


# 1. Host profile initialization

def create_host_profile(address):

    ip = ip_address(address)

    if is_special_address(ip):
        scope = "Special"

    elif ip.version != LOCAL_NETWORK.version:
        scope = "Unknown"

    elif ip in LOCAL_NETWORK:
        scope = "Internal"

    else:
        scope = "External"

    return {
        "ip_address": str(ip),
        "scope": scope,

        "first_seen": None,
        "last_seen": None,

        "sent_packets": 0,
        "received_packets": 0,

        "sent_bytes": 0,
        "received_bytes": 0,

        "flow_count": 0,
        "active_flows": 0,
        "completed_flows": 0,

        "first_sender_flows": 0,
        "single_packet_flows": 0,
        "unidirectional_flows": 0,

        "peers": set(),

        "tcp_destination_ports": set(),
        "udp_destination_ports": set(),

        "protocols": Counter(),

        "tcp_syn_packets": 0,
        "tcp_syn_ack_packets": 0,
        "tcp_rst_packets": 0,

        "tcp_syn_targets": set()
    }


# 2. Packet-level observations

def update_packet_profiles(profiles, packet):

    source, destination = flow.get_packet_endpoints(
        packet
    )

    src, sport = source
    dst, dport = destination

    for address in {src, dst}:

        if address not in profiles:

            profiles[address] = create_host_profile(
                address
            )

        profile = profiles[address]

        timestamp = flow.format_timestamp(
            flow.parse_timestamp(packet["timestamp"])
        )

        if profile["first_seen"] is None:

            profile["first_seen"] = timestamp

        profile["last_seen"] = timestamp

        # Count each incident packet once per host.

        profile["protocols"][packet["protocol"]] += 1

    sender = profiles[src]
    receiver = profiles[dst]

    sender["sent_packets"] += 1
    sender["sent_bytes"] += packet["packet_size"]

    receiver["received_packets"] += 1
    receiver["received_bytes"] += packet["packet_size"]

    # Track communication peers.

    if src != dst:

        sender["peers"].add(dst)
        receiver["peers"].add(src)

    # TCP behavior observations.

    if packet["protocol"] == "TCP":

        sender["tcp_destination_ports"].add(dport)

        flags = flow.parse_tcp_flags(
            packet.get("tcp_flags")
        )

        if (
            "S" in flags
            and not flags.intersection({"A", "R", "F"})
        ):

            sender["tcp_syn_packets"] += 1

            sender["tcp_syn_targets"].add(
                (dst, dport)
            )

        if "S" in flags and "A" in flags:

            sender["tcp_syn_ack_packets"] += 1

        if "R" in flags:

            sender["tcp_rst_packets"] += 1

    # UDP behavior observations.

    elif packet["protocol"] == "UDP":

        sender["udp_destination_ports"].add(dport)


# 3. Flow-level observations

def update_flow_profiles(profiles, records):

    for record in records:

        src = record["source_ip"]
        dst = record["destination_ip"]

        profiles[src]["first_sender_flows"] += 1

        for address in {src, dst}:

            profile = profiles[address]

            profile["flow_count"] += 1

            if record["state"] == "Active":

                profile["active_flows"] += 1

            else:

                profile["completed_flows"] += 1

            if record["packet_count"] == 1:

                profile["single_packet_flows"] += 1

            if (
                record["forward_packets"] == 0
                or record["reverse_packets"] == 0
            ):

                profile["unidirectional_flows"] += 1


# 4. JSON-compatible profile and traffic rates

def serialize_host_profile(profile, duration):

    result = profile.copy()

    result["peers"] = sorted(
        profile["peers"]
    )

    result["unique_peers"] = len(
        profile["peers"]
    )

    for field in (
        "tcp_destination_ports",
        "udp_destination_ports"
    ):

        result[field] = sorted(profile[field])

        result["unique_" + field] = len(
            profile[field]
        )

    targets = profile["tcp_syn_targets"]

    result["tcp_syn_targets"] = [
        {
            "ip_address": address,
            "port": port
        }

        for address, port in sorted(targets)
    ]

    result["tcp_syn_target_count"] = len(targets)

    result["tcp_syn_unique_hosts"] = len({
        address
        for address, port in targets
    })

    result["tcp_syn_unique_ports"] = len({
        port
        for address, port in targets
    })

    result["protocols"] = dict(
        sorted(profile["protocols"].items())
    )

    # Calculate rates across the complete analysis window.

    for side in ("sent", "received"):

        packets = profile[side + "_packets"]

        size = profile[side + "_bytes"]

        result[side + "_packets_per_second"] = round(
            packets / duration,
            2
        )

        result[side + "_bits_per_second"] = round(
            size * 8 / duration,
            2
        )

    return result


# 5. Complete behavior analysis

def build_host_behavior(
    packets,
    start_time,
    end_time
):

    start = flow.parse_timestamp(start_time)
    end = flow.parse_timestamp(end_time)

    duration = flow.validate_flow_window(
        start, end
    )

    state = flow.create_flow_processing_state()

    profiles = {}

    # Reconstruct flows and collect host behavior.

    for packet in packets:

        if flow.process_flow_packet(state, packet):

            timestamp = flow.parse_timestamp(
                packet["timestamp"]
            )

            if not start <= timestamp < end:

                raise ValueError(
                    "Packet is outside the analysis window."
                )

            update_packet_profiles(
                profiles,
                packet
            )

    # Finalize the reconstructed flows.

    lifecycle = flow.finalize_flow_window(
        state, end
    )

    consistency = flow.validate_flow_consistency(
        state
    )

    update_flow_profiles(
        profiles,
        flow.collect_flow_records(state)
    )

    # Verify packet and byte totals.
    # Every analyzed packet is sent and received once.

    for side in ("sent", "received"):

        if sum(
            p[side + "_packets"]
            for p in profiles.values()
        ) != state["analyzed_packets"]:

            raise RuntimeError(
                "Host packet totals are inconsistent."
            )

        if sum(
            p[side + "_bytes"]
            for p in profiles.values()
        ) != state["analyzed_bytes"]:

            raise RuntimeError(
                "Host byte totals are inconsistent."
            )

    # Serialize each host profile.

    records = [
        serialize_host_profile(profile, duration)
        for profile in profiles.values()
    ]

    records.sort(
        key=lambda p: (
            -p["sent_bytes"],
            p["ip_address"]
        )
    )

    return {

        "analysis_type": "network_behavior_analysis",

        "schema_version": "1.0",

        "monitored_network": str(LOCAL_NETWORK),

        "window_start": flow.format_timestamp(start),

        "window_end": flow.format_timestamp(end),

        "window_duration_seconds": duration,

        "total_packets": state["total_packets"],

        "analyzed_packets": state["analyzed_packets"],

        "excluded_packets": state["excluded_packets"],

        "unsupported_packets": state["unsupported_packets"],

        "invalid_packets": state["invalid_packets"],

        "analyzed_bytes": state["analyzed_bytes"],

        "exclusion_reasons": dict(
            state["exclusion_reasons"]
        ),

        "total_flows": consistency["total_flows"],

        "active_flows": lifecycle["active_flows"],

        "completed_flows": lifecycle["completed_flows"],

        "total_hosts": len(records),

        "host_scope_distribution": dict(
            sorted(
                Counter(
                    p["scope"]
                    for p in records
                ).items()
            )
        ),

        "host_profiles": records
    }


def get_behavior_analysis(
    start_time=None,
    end_time=None
):

    retrieval = flow.get_flow_window_packets(
        start_time,
        end_time
    )

    result = build_host_behavior(
        retrieval["packets"],
        retrieval["window_start"],
        retrieval["window_end"]
    )

    result["packet_retrieval"] = {
        key: value

        for key, value in retrieval.items()

        if key != "packets"
    }

    return result


# 6. Command-line interface

def main(argv=None):

    parser = argparse.ArgumentParser(
        description="Analyze observed network behavior by host."
    )

    parser.add_argument("--start-time")

    parser.add_argument("--end-time")

    parser.add_argument(
        "--compact",
        action="store_true"
    )

    args = parser.parse_args(argv)

    try:

        result = get_behavior_analysis(
            args.start_time,
            args.end_time
        )

        if args.compact:

            print(
                json.dumps(
                    result,
                    separators=(",", ":"),
                    allow_nan=False
                )
            )

        else:

            print(
                json.dumps(
                    result,
                    indent=4,
                    allow_nan=False
                )
            )

    except ValueError as error:

        parser.error(str(error))

    except (
        sqlite3.Error,
        OSError,
        RuntimeError
    ) as error:

        parser.exit(
            1,
            f"Behavior analysis failed: {error}\n"
        )

    return 0


if __name__ == "__main__":

    raise SystemExit(main())