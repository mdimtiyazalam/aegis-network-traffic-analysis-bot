"""On-demand review of stored packets across batches. Never inserts detections."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from config.settings import DATABASE_PATH
from analysis.behavior_analysis import build_host_behavior
from analysis.flow_analysis import get_flow_packet_candidates, parse_timestamp
from detection.anomaly_detection import detect_behavior


def review(path=DATABASE_PATH, end=None, seconds=60, limit=4096):
    if type(seconds) is not int or not 1 <= seconds <= 300:
        raise ValueError("Choose a window of 1 to 300 seconds.")
    if type(limit) is not int or not 1 <= limit <= 4096:
        raise ValueError("Choose a packet limit of 1 to 4096.")
    end = parse_timestamp(end) if end is not None else datetime.now(timezone.utc)
    start = end - timedelta(seconds=seconds)
    records = []
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
        db.row_factory = sqlite3.Row
        for row in get_flow_packet_candidates(db, start, end):
            stamp = parse_timestamp(row["timestamp"])
            if start <= stamp < end:
                if len(records) >= limit:
                    raise ValueError("Too many packets. Use a shorter window. No partial result.")
                records.append((stamp, row["id"], dict(row)))
    records.sort(key=lambda r: (r[0], r[1]))
    data = build_host_behavior([r[2] for r in records], start, end)
    detection = detect_behavior(data)
    return {"mode": "read-only", "start": start.isoformat(), "end": end.isoformat(),
            "stored_packets": len(records), "summary": detection["summary"],
            "alerts": detection["alerts"]}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--end", help="Optional ISO timestamp in UTC")
    args = parser.parse_args()
    try:
        print(json.dumps(review(seconds=args.seconds, end=args.end), indent=2))
    except (ValueError, sqlite3.Error) as error:
        parser.error(str(error))
