"""Rule-based detection of potentially unusual observed network behavior."""

import argparse
import hashlib
import json
import math
import sqlite3

from collections import defaultdict, Counter
from dataclasses import dataclass, asdict

from analysis.behavior_analysis import get_behavior_analysis
from analysis.flow_analysis import validate_flow_window


# 1. Configurable lab thresholds

@dataclass(frozen=True)
class DetectionThresholds:

    vertical_scan_ports: int = 20
    horizontal_scan_hosts: int = 10

    syn_min_packets: int = 100
    syn_packets_per_second: float = 10.0

    traffic_min_packets: int = 100
    traffic_packets_per_second: float = 200.0
    traffic_bits_per_second: float = 5_000_000.0

    reset_min_packets: int = 20
    reset_min_ratio: float = 0.5

    one_way_min_flows: int = 20
    one_way_min_ratio: float = 0.8

    def __post_init__(self):

        for name in (
            "vertical_scan_ports",
            "horizontal_scan_hosts",
            "syn_min_packets",
            "traffic_min_packets",
            "reset_min_packets",
            "one_way_min_flows"
        ):

            value = getattr(self, name)

            if type(value) is not int or value < 1:

                raise ValueError(
                    f"{name} must be a positive integer."
                )

        for name in (
            "syn_packets_per_second",
            "traffic_packets_per_second",
            "traffic_bits_per_second",
            "reset_min_ratio",
            "one_way_min_ratio"
        ):

            value = getattr(self, name)

            if (
                type(value) not in (int, float)
                or not math.isfinite(value)
                or value <= 0
            ):

                raise ValueError(
                    f"{name} must be a positive finite number."
                )

            if name.endswith("_ratio") and value > 1:

                raise ValueError(
                    f"{name} cannot exceed 1."
                )


# 2. Deterministic alert records

def create_alert(
    analysis,
    profile,
    rule,
    subject,
    severity,
    title,
    explanation,
    evidence
):

    identity = {
        "rule_id": rule,
        "host": profile["ip_address"],
        "subject": subject,
        "window_start": analysis["window_start"],
        "window_end": analysis["window_end"]
    }

    alert_id = hashlib.sha256(
        json.dumps(
            identity,
            sort_keys=True
        ).encode("utf-8")
    ).hexdigest()

    return {

        "alert_id": alert_id,

        **identity,

        "host_scope": profile["scope"],

        "severity": severity,

        "title": title,

        "description": explanation,

        "evidence": evidence
    }


# 3. Per-host detection rules

def detect_host(
    analysis,
    profile,
    thresholds
):

    alerts = []

    duration = analysis["window_duration_seconds"]

    def emit(
        rule,
        subject,
        severity,
        title,
        explanation,
        evidence
    ):

        alerts.append(
            create_alert(
                analysis,
                profile,
                rule,
                subject,
                severity,
                title,
                explanation,
                evidence
            )
        )

    # Group initial SYN targets.

    by_host = defaultdict(set)

    by_port = defaultdict(set)

    for target in profile["tcp_syn_targets"]:

        address = target["ip_address"]

        port = target["port"]

        by_host[address].add(port)

        by_port[port].add(address)

    # Rule 1. Possible vertical TCP scanning

    for address, ports in sorted(by_host.items()):

        if len(ports) >= thresholds.vertical_scan_ports:

            emit(
                "TCP_VERTICAL_SCAN",

                address,

                "Medium",

                "Possible vertical TCP port scanning",

                "Initial SYN packets targeted many distinct "
                "ports on one destination; investigate "
                "whether authorized.",

                {
                    "destination_ip": address,

                    "unique_ports": len(ports),

                    "destination_ports": sorted(ports),

                    "threshold": thresholds.vertical_scan_ports
                }
            )

    # Rule 2. Possible horizontal TCP scanning

    for port, hosts in sorted(by_port.items()):

        if len(hosts) >= thresholds.horizontal_scan_hosts:

            emit(
                "TCP_HORIZONTAL_SCAN",

                str(port),

                "Medium",

                "Possible horizontal TCP scanning",

                "Initial SYN packets targeted the same port on "
                "many destinations; investigate whether authorized.",

                {
                    "destination_port": port,

                    "unique_hosts": len(hosts),

                    "destination_ips": sorted(hosts),

                    "threshold": thresholds.horizontal_scan_hosts
                }
            )

    # Rule 3. High TCP SYN activity

    syn = profile["tcp_syn_packets"]

    syn_rate = syn / duration

    if (
        syn >= thresholds.syn_min_packets
        and syn_rate >= thresholds.syn_packets_per_second
    ):

        emit(
            "HIGH_TCP_SYN_ACTIVITY",

            "sent",

            "Medium",

            "High TCP SYN activity",

            "Observed initial SYN volume and average rate "
            "exceed configured thresholds.",

            {
                "syn_packets": syn,

                "syn_packets_per_second": round(
                    syn_rate, 6
                ),

                "minimum_packets": thresholds.syn_min_packets,

                "rate_threshold": thresholds.syn_packets_per_second
            }
        )

    # Rule 4. High observed traffic volume

    for side in ("sent", "received"):

        packets = profile[side + "_packets"]

        size = profile[side + "_bytes"]

        pps = packets / duration

        bps = size * 8 / duration

        if (
            packets >= thresholds.traffic_min_packets
            and (
                pps >= thresholds.traffic_packets_per_second
                or bps >= thresholds.traffic_bits_per_second
            )
        ):

            emit(
                "HIGH_TRAFFIC_VOLUME",

                side,

                "Medium",

                f"High {side} traffic volume",

                "Observed window-average traffic exceeds a "
                "configured packet-rate or bit-rate threshold.",

                {
                    "direction": side,

                    "packet_count": packets,

                    "total_bytes": size,

                    "packets_per_second": round(pps, 6),

                    "bits_per_second": round(bps, 6),

                    "minimum_packets": thresholds.traffic_min_packets,

                    "packet_rate_threshold":
                        thresholds.traffic_packets_per_second,

                    "bit_rate_threshold":
                        thresholds.traffic_bits_per_second
                }
            )

    # Rule 5. High TCP reset activity

    resets = profile["tcp_rst_packets"]

    sent = profile["sent_packets"]

    reset_ratio = (
        resets / sent
        if sent
        else 0.0
    )

    if (
        resets >= thresholds.reset_min_packets
        and reset_ratio >= thresholds.reset_min_ratio
    ):

        emit(
            "HIGH_TCP_RESET_ACTIVITY",

            "sent",

            "Low",

            "High TCP reset activity",

            "Many observed sent packets carry TCP RST; this may "
            "indicate rejected or interrupted connections.",

            {
                "rst_packets": resets,

                "sent_packets": sent,

                "rst_share": round(reset_ratio, 6),

                "minimum_resets": thresholds.reset_min_packets,

                "ratio_threshold": thresholds.reset_min_ratio
            }
        )

    # Rule 6. High one-way flow ratio

    total = profile["flow_count"]

    one_way = profile["unidirectional_flows"]

    ratio = (
        one_way / total
        if total
        else 0.0
    )

    if (
        total >= thresholds.one_way_min_flows
        and ratio >= thresholds.one_way_min_ratio
    ):

        emit(
            "HIGH_ONE_WAY_FLOW_RATIO",

            "all_flows",

            "Low",

            "High one-way flow ratio",

            "Many associated flows have traffic observed in only "
            "one direction; capture visibility may affect this.",

            {
                "total_flows": total,

                "one_way_flows": one_way,

                "one_way_ratio": round(ratio, 6),

                "minimum_flows": thresholds.one_way_min_flows,

                "ratio_threshold": thresholds.one_way_min_ratio
            }
        )

    return alerts


# 4. Complete detection pipeline

def detect_behavior(
    analysis,
    thresholds=None
):

    if thresholds is None:

        thresholds = DetectionThresholds()

    if not isinstance(
        thresholds,
        DetectionThresholds
    ):

        raise ValueError(
            "Invalid detection threshold configuration."
        )

    if analysis.get(
        "analysis_type"
    ) != "network_behavior_analysis":

        raise ValueError(
            "Network behavior analysis input is required."
        )

    duration = validate_flow_window(
        analysis["window_start"],
        analysis["window_end"]
    )

    if duration != analysis["window_duration_seconds"]:

        raise ValueError(
            "Inconsistent analysis window duration."
        )

    alerts = []

    eligible_hosts = 0

    for profile in analysis["host_profiles"]:

        # Skip special and unconfigured-address-family profiles.

        if profile["scope"] not in (
            "Internal",
            "External"
        ):

            continue

        eligible_hosts += 1

        alerts.extend(
            detect_host(
                analysis,
                profile,
                thresholds
            )
        )

    # Deterministic severity-based ordering

    priorities = {
        "High": 0,
        "Medium": 1,
        "Low": 2
    }

    alerts.sort(
        key=lambda alert: (
            priorities[alert["severity"]],
            alert["rule_id"],
            alert["host"],
            alert["subject"]
        )
    )

    severity_counts = Counter(
        a["severity"]
        for a in alerts
    )

    return {

        "analysis_type": "network_anomaly_detection",

        "schema_version": "1.0",

        "detection_method": "rule_based",

        "window_start": analysis["window_start"],

        "window_end": analysis["window_end"],

        "window_duration_seconds": duration,

        "thresholds": asdict(thresholds),

        "summary": {

            "analyzed_packets": analysis["analyzed_packets"],

            "excluded_packets": analysis["excluded_packets"],

            "total_flows": analysis["total_flows"],

            "total_hosts": analysis["total_hosts"],

            "eligible_hosts": eligible_hosts,

            "skipped_hosts": (
                analysis["total_hosts"] - eligible_hosts
            ),

            "total_alerts": len(alerts),

            "affected_hosts": len({
                a["host"]
                for a in alerts
            }),

            "severity_counts": {
                severity: severity_counts[severity]

                for severity in (
                    "High",
                    "Medium",
                    "Low"
                )
            },

            "rule_counts": dict(
                sorted(
                    Counter(
                        a["rule_id"]
                        for a in alerts
                    ).items()
                )
            )
        },

        "alerts": alerts
    }


def get_detection_analysis(
    start_time=None,
    end_time=None,
    thresholds=None
):

    analysis = get_behavior_analysis(
        start_time,
        end_time
    )

    return detect_behavior(
        analysis,
        thresholds
    )


# 5. Command-line interface

def main(argv=None):

    parser = argparse.ArgumentParser(
        description=(
            "Detect potentially unusual "
            "observed network activity."
        )
    )

    parser.add_argument("--start-time")

    parser.add_argument("--end-time")

    parser.add_argument(
        "--compact",
        action="store_true"
    )

    args = parser.parse_args(argv)

    try:

        result = get_detection_analysis(
            args.start_time,
            args.end_time
        )

        print(
            json.dumps(
                result,

                indent=None if args.compact else 4,

                separators=(
                    (",", ":")
                    if args.compact
                    else None
                ),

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
            f"Detection analysis failed: {error}\n"
        )

    return 0


if __name__ == "__main__":

    raise SystemExit(main())