"""Disposable baseline investigation. Never starts a live operator session."""
import argparse
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from analysis.aegis_baseline import STEP, assess
from dashboard.operator import session
from database import db_manager, alert_repository as repo
from detection.anomaly_detection import get_detection_analysis
from detection.aegis_spike import RULE, finding

HOST = "192.168.195.130"


def seed(path, count=100):
    path = Path(path).resolve(strict=True)
    if path.name != "synthetic.sqlite" or path != Path(db_manager.DATABASE_PATH).resolve():
        raise RuntimeError("Expected the disposable lab database")
    now = datetime.now(timezone.utc)
    end = now.replace(minute=now.minute//5*5, second=0, microsecond=0)
    slots = [(end-timedelta(days=d)-i*STEP,10) for d in (3,2,1) for i in range(9,-1,-1)]
    slots.append((end,count))
    with closing(sqlite3.connect(path)) as db,db:
        if db.execute("SELECT COUNT(*) FROM packets").fetchone()[0]:
            raise ValueError("Use an empty lab")
        for stop,n in slots:
            db.executemany("""INSERT INTO packets
                (timestamp,source_ip,destination_ip,protocol,source_port,destination_port,packet_size)
                VALUES (?,?,'192.168.195.20','UDP',51000,5300,96)""",
                [((stop-STEP+timedelta(seconds=i+1)).isoformat(),HOST) for i in range(n)])
    for stop,n in slots:
        result = get_detection_analysis(stop-STEP, stop)
        if result["alerts"] or result["summary"]["analyzed_packets"] != n:
            raise RuntimeError("Unexpected lab counts or additional rule matches")
        if stop == end:
            b = assess(HOST,end,path,completed_window=(stop-STEP,stop))
            if b["current"] != n or not b["ready"] or b["limit"] != 20:
                raise RuntimeError("Unexpected lab baseline")
            alert = finding(b,"Internal")
            if alert:
                result["alerts"].append(alert)
                result["summary"].update(total_alerts=1,affected_hosts=1,rule_counts={RULE:1})
                result["summary"]["severity_counts"]["Medium"]=1
                result["detection_method"]="rules_and_host_baseline"
        repo.save_detection_run(result)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port",type=int,default=8083)
    args=parser.parse_args()
    with session(args.port,demo_seed=seed) as http:
        print(f"SYNTHETIC SPIKE LAB   http://127.0.0.1:{http.server_port}/")
        print("Private session key file:",http.keyfile)
        print("Security alerts > Inspect. Ctrl+C removes the lab and review history.",flush=True)
        try:
            http.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__=="__main__":
    main()
