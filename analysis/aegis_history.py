"""Read-only traffic history over stored packet metadata, with optional IP filter."""
import argparse
import json
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from config.settings import LAB_NETWORK

from pathlib import Path

from analysis.time_window_analysis import parse_timestamp
from database import db_manager

# Window in minutes -> bucket in minutes
WINDOWS = {15: 1, 60: 5, 360: 30, 1440: 60, 10080: 360}


LAB = ip_network(LAB_NETWORK, strict=False)
BROADCAST = LAB.broadcast_address if LAB.version == 4 and LAB.prefixlen < 31 else None


def endpoint(value):
    try:
        ip = ip_address(value)
    except ValueError:
        return None
    return None if ip == BROADCAST or ip.is_multicast or ip.is_unspecified or str(ip) == "255.255.255.255" else str(ip)


def history(minutes=1440, end=None, host=None, path=None, *, include_alerts=False):
    if type(minutes) is not int or minutes not in WINDOWS:
        raise ValueError("Unsupported history range")
    if host is not None:
        host = endpoint(host)
        if not host:
            raise ValueError("Specify an individual IPv4 or IPv6 address")
    stop = datetime.now(timezone.utc) if end is None else parse_timestamp(end)
    start = stop - timedelta(minutes=minutes)
    step = timedelta(minutes=WINDOWS[minutes])
    buckets = [dict(start=(start+i*step).isoformat(), packets=0, bytes=0, runs=0)
               for i in range(minutes//WINDOWS[minutes])]
    protocols, peers, hosts = Counter(), Counter(), {}
    # The capture writer uses UTC. Widen indexed bounds for timezone offsets,
    # then compare aware timestamps exactly, including microseconds.
    bounds = ((start-timedelta(days=1)).date().isoformat(),
              (stop+timedelta(days=2)).date().isoformat())
    uri = Path(db_manager.DATABASE_PATH if path is None else path).resolve().as_uri()+"?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        for (raw,) in db.execute("SELECT recorded_at FROM detection_runs WHERE recorded_at>=? AND recorded_at<?", bounds):
            stamp = parse_timestamp(raw)
            if start <= stamp < stop:
                buckets[(stamp-start)//step]["runs"] += 1
        for raw, src, dst, proto, size in db.execute(
                "SELECT timestamp,source_ip,destination_ip,protocol,packet_size FROM packets "
                "WHERE timestamp>=? AND timestamp<?", bounds):
            stamp = parse_timestamp(raw)
            if not start <= stamp < stop:
                continue
            src, dst = endpoint(src), endpoint(dst)
            if host and host not in (src, dst):
                continue
            bucket = buckets[(stamp-start)//step]
            bucket["packets"] += 1
            bucket["bytes"] += size
            protocols[proto] += 1
            for addr in {src, dst} - {None}:
                if host and addr != host:
                    peers[addr] += 1
                    continue
                item = hosts.setdefault(addr, dict(ip=addr, packets=0, same_ip=0, sent=0, received=0,
                                       bytes=0, first=stamp, last=stamp))
                item["packets"] += 1
                item["bytes"] += size
                item["same_ip"] += int(src == dst)
                item["sent"] += int(addr == src)
                item["received"] += int(addr == dst)
                item["first"] = min(item["first"], stamp)
                item["last"] = max(item["last"], stamp)
        extra = {}
        if include_alerts:
            counts = Counter()
            rows = db.execute(
                "SELECT first_recorded_at,host,severity,status,title FROM alerts "
                "WHERE first_recorded_at>=? AND first_recorded_at<?", bounds)
            for raw, addr, severity, status, title in rows:
                if start <= parse_timestamp(raw) < stop and (not host or endpoint(addr) == host):
                    counts[(severity, status, title)] += 1
            extra["findings"] = counts
            extra["synthetic"] = Path(db_manager.DATABASE_PATH if path is None else path).name == "synthetic.sqlite"
    ranking = sorted(hosts.values(), key=lambda h: (-h["packets"], h["ip"]))[:10]
    for item in ranking:
        for field in ("first", "last"):
            item[field] = item[field].isoformat()
    peak = max(buckets, key=lambda b: b["packets"])
    return dict(start=start.isoformat(), end=stop.isoformat(), host=host,
                bucket_minutes=WINDOWS[minutes], packets=sum(protocols.values()),
                bytes=sum(b["bytes"] for b in buckets), protocols=dict(protocols),
                global_runs=sum(b["runs"] for b in buckets),
                peak=peak.copy() if peak["packets"] else None, hosts=ranking,
                peers=dict(sorted(peers.items(),key=lambda x:(-x[1],x[0]))[:10]), buckets=buckets, **extra)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--minutes", type=int, choices=WINDOWS, default=1440)
    parser.add_argument("--end", help="Exclusive ISO timestamp with UTC offset")
    parser.add_argument("--host", help="Only packets involving this IP")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        data = history(args.minutes,args.end,args.host)
    except (ValueError, sqlite3.Error, OverflowError) as error:
        parser.error(str(error))
    if args.json:
        print(json.dumps(data,indent=2))
        return
    print("AEGIS   |   Stored traffic   |  ", data["host"] or "All packets")
    print(data["start"], "to", data["end"], "(end excluded)")
    print(data["packets"],"packets  | ",data["bytes"],"bytes  | ",data["global_runs"],"global detection runs")
    print("Protocols  ",data["protocols"])
    print("Bucket start UTC       Packets      Bytes   Global runs")
    for b in data["buckets"]:
        print(f'{b["start"][:19]:19} {b["packets"]:10} {b["bytes"]:10} {b["runs"]:10}')
    if data["peak"]:
        print("Busiest interval starts",data["peak"]["start"],"with",data["peak"]["packets"],"packets")
    print("Top IP endpoints by packets (a packet may involve two endpoints)")
    for h in data["hosts"]:
        print(h["ip"],"| packets",h["packets"],"| same IP",h["same_ip"],"| sent",h["sent"],"| received",h["received"],"| bytes",h["bytes"],"| last",h["last"])
    if any(h["same_ip"] for h in data["hosts"]):
        print("Same-IP packets count once in packets and once in each direction.")
    if data["host"]:
        print("Top peers by packets  ",data["peers"])
    print("Run counts use recording time. Empty intervals do not prove network inactivity.")


if __name__ == "__main__":
    main()
