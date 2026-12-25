"""Read-only, experimental host packet baseline. No alert or status writes."""
import argparse
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median

from analysis.aegis_history import endpoint
from analysis.time_window_analysis import parse_timestamp
from database import db_manager

STEP = timedelta(minutes=5)
MIN_SECONDS = 240
MIN_ACTIVE = 20
MIN_DAYS = 3


def coverage(start, stop, windows):
    """Count overlap with the union of completed analysis windows, once per second."""
    seconds = [0.0] * ((stop - start) // STEP)
    cursor = start
    for left, right in sorted(windows):
        left, right = max(cursor, left), min(stop, right)
        while left < right:
            i = (left-start) // STEP
            edge = min(right, start + STEP*(i+1))
            seconds[i] += (edge-left).total_seconds()
            left = edge
        cursor = max(cursor, right)
    return seconds


def compare(start, seconds, packets):
    # Reserve the last complete interval exclusively for evaluation.
    good = [i for i, s in enumerate(seconds[:-1]) if s >= MIN_SECONDS]
    active = [i for i in good if packets[i]]
    days = len({(start+i*STEP).date() for i in active})
    result = dict(history=len(seconds)-1, sufficient=len(good), active=len(active),
                  days=days, quiet=len(good)-len(active), missing=seconds[:-1].count(0),
                  current_seconds=seconds[-1], current=packets[-1],
                  ready=len(active) >= MIN_ACTIVE and days >= MIN_DAYS)
    if result["ready"]:
        center = median(packets[i] for i in active)
        mad = median(abs(packets[i]-center) for i in active)
        # Experimental upper fence. Floors prevent tiny changes triggering on flat data.
        limit = max(center + 6*mad, 2*center, center+10)
        result.update(median=center, mad=mad, limit=limit)
    if seconds[-1] < MIN_SECONDS:
        state = "Insufficient analysis coverage in the evaluation interval"
    elif not packets[-1]:
        state = "No matching packets in the evaluation interval"
    elif not result["ready"]:
        state = "Learning: insufficient active history"
    elif packets[-1] > result["limit"]:
        state = "Review: unusually high stored packet count"
    else:
        state = "No packet-count spike above the experimental threshold"
    result["state"] = state
    return result


def analysis_windows(db, start, stop):
    # A second pass over stored metadata cannot add observation time.
    for a, b in db.execute(
            "SELECT window_start,window_end FROM detection_runs "
            "WHERE result_json NOT LIKE '%host_baseline_review%'"):
        left, right = parse_timestamp(a), parse_timestamp(b)
        if left < stop and right > start and right > left:
            yield left, right


def assess(host, end=None, path=None, *, completed_window=None):
    host = endpoint(host)
    if not host:
        raise ValueError("Choose an individual IP address")
    stop = parse_timestamp(end) if end is not None else datetime.now(timezone.utc)
    stop = stop.replace(minute=stop.minute//5*5, second=0, microsecond=0)
    start = stop - STEP - timedelta(days=7)
    packets = [0] * ((stop-start)//STEP)
    windows = []
    # A just-completed analysis may be awaiting its first database commit.
    if completed_window is not None:
        left, right = map(parse_timestamp, completed_window)
        if left != stop-STEP or right != stop:
            raise ValueError("Completed window must match the evaluation interval")
        windows.append((left,right))
    uri = Path(path if path is not None else db_manager.DATABASE_PATH).resolve().as_uri()
    with closing(sqlite3.connect(uri+"?mode=ro", uri=True, timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        windows.extend(analysis_windows(db, start, stop))
        bounds = ((start-timedelta(days=1)).date().isoformat(),
                  (stop+timedelta(days=2)).date().isoformat())
        for raw,src,dst in db.execute(
                "SELECT timestamp,source_ip,destination_ip FROM packets "
                "WHERE timestamp>=? AND timestamp<?",bounds):
            stamp = parse_timestamp(raw)
            if start <= stamp < stop and host in (endpoint(src),endpoint(dst)):
                packets[(stamp-start)//STEP] += 1
    return dict(host=host, start=start.isoformat(), end=stop.isoformat(),
                target=(stop-STEP).isoformat(), **compare(start, coverage(start,stop,windows), packets))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--host")
    mode.add_argument("--demo", action="store_true", help="Synthetic counts only, no database access")
    parser.add_argument("--end",help="Timezone-aware ISO end, rounded down to five minutes UTC")
    args = parser.parse_args()
    if args.demo:
        if args.end:
            parser.error("--end applies only to --host")
        print("SYNTHETIC | 30 active intervals across three days | 10 packets each")
        start = datetime(2026,12,21,tzinfo=timezone.utc)
        training = ([10]*10+[0]*278)*3
        for count, seconds in [(12,300),(100,300),(100,60)]:
            d = compare(start,[300]*len(training)+[seconds],training+[count])
            print(f"{count} packets | {seconds}s analysed | review above {d['limit']:g} | {d['state']}")
        return
    try:
        d = assess(args.host,args.end)
    except (ValueError,OverflowError,sqlite3.Error) as err:
        parser.error(str(err))
    print("AEGIS | Host activity |", d["host"])
    print("Training:", d["start"], "to", d["target"], "(exclusive)")
    print("5-minute intervals:",d["history"],"| No analysis overlap:",d["missing"],
          "| Partial below 240s:",d["history"]-d["missing"]-d["sufficient"])
    print("At least 240s analysed:",d["sufficient"],"| No host packets:",d["quiet"])
    print(f"Active intervals: {d['active']} (need {MIN_ACTIVE}) | Active UTC dates: {d['days']} (need {MIN_DAYS})")
    print("Baseline:", "Experimental" if d["ready"] else "Learning")
    if d["ready"]:
        print("Active median:",d["median"],"| Median absolute deviation:",d["mad"],
              "| Review above:",d["limit"],"packets")
    print("Evaluation:", d["target"], "to", d["end"], "(exclusive)")
    print(f"Analysed overlap: {d['current_seconds']:.1f}/300s | Host packets: {d['current']}")
    print(d["state"])
    print("Analysis windows estimate coverage. Packet capture may be incomplete.")
    print("Read-only assessment. No alerts created.")


if __name__ == "__main__":
    main()
