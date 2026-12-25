import sqlite3
import unittest
from contextlib import closing
from datetime import datetime,timezone,timedelta
from agent.aegis_spikes import run,internal
from analysis.aegis_baseline import STEP,assess
from aegis_alert_lab import sandbox
from database import alert_repository as repo
from dashboard.server import get_overview

HOST="192.168.195.130"
END=datetime(2026,12,25,7,15,tzinfo=timezone.utc)


class LiveSpikeTests(unittest.TestCase):
    def setUp(self):
        self.path=self.enterContext(sandbox())

    def fixture(self,count=100,seconds=270,days=3,peer="203.0.113.7"):
        slots=[(END-timedelta(days=d)-STEP*i,10,300)
               for d in range(1,days+1) for i in range(10)]
        slots.append((END,count,seconds))
        with closing(sqlite3.connect(self.path)) as db,db:
            for i,(end,n,length) in enumerate(slots):
                start=end-STEP
                db.execute("INSERT INTO detection_runs VALUES (?,?,?,?,?,?,?)",
                           (str(i),end.isoformat(),start.isoformat(),
                            (start+timedelta(seconds=length)).isoformat(),n,0,'{"summary":{}}'))
                db.executemany("INSERT INTO packets(timestamp,source_ip,destination_ip,protocol,packet_size) VALUES (?,?,?,?,?)",
                               [((start+timedelta(seconds=j)).isoformat(),HOST,peer,"UDP",96)
                                for j in range(n)])

    def test_preview(self):
        self.fixture()
        before=self.path.read_bytes()
        d=run(END+timedelta(minutes=1))
        self.assertEqual((d["candidates"],d["created"]),(1,0))
        self.assertEqual(d["assessments"][0],assess(HOST,END))
        self.assertEqual(before,self.path.read_bytes())

    def test_commit_replay(self):
        self.fixture()
        self.assertEqual(run(END,True)["created"],1)
        info=get_overview()
        self.assertEqual(info["latest_run"]["analyzed_packets"],100)
        self.assertEqual(info["totals"]["total_packets"],400)
        aid=info["priority_alert"]["alert_id"]
        repo.update_alert_status(aid,"Acknowledged")
        repo.update_alert_status(aid,"Resolved")
        self.assertEqual(run(END,True)["created"],0)
        record=repo.get_alert(aid)
        self.assertEqual((record["status"],record["observation_count"]),("Resolved",1))
        self.assertEqual(assess(HOST,END)["current_seconds"],270)

    def test_learning(self):
        self.fixture(days=2)
        self.assertEqual(run(END,True)["created"],0)

    def test_partial(self):
        self.fixture(seconds=239)
        self.assertEqual(run(END,True)["created"],0)

    def test_exact_limit(self):
        self.fixture(count=20)
        self.assertEqual(run(END,True)["created"],0)

    def test_two_hosts(self):
        self.fixture(peer="192.168.195.20")
        self.assertEqual(run(END,True)["created"],2)

    def test_self_and_broadcast(self):
        self.assertEqual(internal(HOST,HOST),{HOST})
        self.assertEqual(internal(HOST,"192.168.195.255"),{HOST})

    def test_empty(self):
        self.assertEqual(run(END,True)["created"],0)
        self.assertEqual(get_overview()["totals"]["total_runs"],0)
