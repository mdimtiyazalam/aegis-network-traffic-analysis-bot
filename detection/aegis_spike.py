"""Build a review finding from a qualifying host baseline. No database writes."""
from analysis.time_window_analysis import parse_timestamp, format_timestamp
from analysis.aegis_baseline import MIN_ACTIVE, MIN_DAYS, MIN_SECONDS
from detection.anomaly_detection import create_alert

RULE = "HOST_PACKET_SPIKE"


def finding(b, scope):
    if (not b["ready"] or b["days"] < MIN_DAYS or b["active"] < MIN_ACTIVE
            or b["current_seconds"] < MIN_SECONDS or not b["current"] > b["limit"]):
        return None
    evidence = {k:b[k] for k in ("current","current_seconds","active","days","median",
                                  "mad","limit","start","sufficient","history")}
    evidence.update(min_active=MIN_ACTIVE,min_days=MIN_DAYS,min_seconds=MIN_SECONDS)
    return create_alert(
        {"window_start":format_timestamp(parse_timestamp(b["target"])),
         "window_end":format_timestamp(parse_timestamp(b["end"]))},
        {"ip_address":b["host"], "scope":scope}, RULE, "involved", "Medium",
        "Unusual host packet count",
        "The stored five-minute packet count exceeded the experimental host threshold.",
        evidence)
