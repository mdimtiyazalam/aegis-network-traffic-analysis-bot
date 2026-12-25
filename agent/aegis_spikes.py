"""Evaluate the most recently closed UTC interval. Preview unless --commit is set."""
import argparse
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

from analysis.aegis_baseline import STEP, coverage, compare, analysis_windows
from analysis.aegis_history import LAB, endpoint
from analysis.time_window_analysis import parse_timestamp, format_timestamp
from database import alert_repository as repo, db_manager
from detection.aegis_spike import RULE, finding


def internal(src, dst):
    addresses = {endpoint(src), endpoint(dst)} - {None}
    return {a for a in addresses if ip_address(a) in LAB and a != str(LAB.network_address)}


def evaluate(stop):
    target = stop - STEP
    start = target - timedelta(days=7)
    uri = Path(db_manager.DATABASE_PATH).resolve(strict=True).as_uri()
    with closing(sqlite3.connect(uri+"?mode=ro", uri=True, timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        seconds = coverage(start, stop, analysis_windows(db,start,stop))
        counts = {}
        # The project writer uses UTC. Keep the same offset tolerance as Traffic history.
        def rows(lower, upper):
            bounds = ((lower-timedelta(days=1)).date().isoformat(),
                      (upper+timedelta(days=2)).date().isoformat())
            for raw,src,dst in db.execute(
                    "SELECT timestamp,source_ip,destination_ip FROM packets "
                    "WHERE timestamp>=? AND timestamp<?", bounds):
                stamp = parse_timestamp(raw)
                if lower <= stamp < upper:
                    yield stamp,internal(src,dst)
        for _, hosts in rows(target,stop):
            for host in hosts:
                if host not in counts:
                    counts[host] = [0]*len(seconds)
                counts[host][-1] += 1
        if counts:
            for stamp, hosts in rows(start,target):
                for host in hosts.intersection(counts):
                    counts[host][(stamp-start)//STEP] += 1
        saved = {row[0] for row in db.execute(
            "SELECT host FROM alerts WHERE rule_id=? AND window_start=? AND window_end=?",
            (RULE,format_timestamp(target),format_timestamp(stop)))}
    assessments = [dict(host=host, start=start.isoformat(),target=target.isoformat(),
                        end=stop.isoformat(),**compare(start,seconds,counts[host]))
                   for host in sorted(counts)]
    return assessments, seconds[-1], saved


def run(now, commit=False):
    now = parse_timestamp(now)
    stop = now.replace(minute=now.minute//5*5,second=0,microsecond=0)
    assessments, seconds, saved = evaluate(stop)
    alerts = [alert for b in assessments if b["host"] not in saved and (alert:=finding(b,"Internal"))]
    n = len(alerts)
    output = dict(end=stop.isoformat(), seconds=seconds, assessments=assessments,
                  candidates=n, created=0, already_saved=len(saved))
    if not commit or not n:
        return output
    # One review per alerting interval. Packet and flow totals already belong to capture runs.
    result = dict(analysis_type="network_anomaly_detection",schema_version="1.0",
                  detection_method="host_baseline_review",
                  window_start=format_timestamp(stop-STEP),window_end=format_timestamp(stop),
                  window_duration_seconds=300,alerts=alerts,
                  summary=dict(analyzed_packets=0,excluded_packets=0,total_flows=0,
                               total_hosts=len(assessments),eligible_hosts=sum(b["ready"] for b in assessments),
                               skipped_hosts=sum(not b["ready"] for b in assessments),
                               total_alerts=n,affected_hosts=n,rule_counts={RULE:n},
                               severity_counts={"High":0,"Medium":n,"Low":0}))
    output["created"] = repo.save_detection_run(result)["created_alerts"]
    return output


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--commit",action="store_true",help="Save qualifying findings for the latest closed interval")
    mode.add_argument("--end",help="Preview only. ISO timestamp with timezone")
    args = cli.parse_args()
    result = run(args.end if args.end is not None else datetime.now(timezone.utc),args.commit)
    print("COMMIT" if args.commit else "READ-ONLY PREVIEW", "| 5 minutes ending",result["end"])
    print(f"Analysed overlap: {result['seconds']:.1f}/300s | Active internal IPs: {len(result['assessments'])}")
    if not args.commit:
        for b in result["assessments"]:
            print(b["host"],"|",b["current"],"packets |",b["active"],"training intervals |",b["state"])
    print("Candidates:",result["candidates"],"| Already stored for this interval:",result["already_saved"],
          "| New alerts:",result["created"])


if __name__ == "__main__":
    main()
