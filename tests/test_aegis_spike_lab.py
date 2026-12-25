import json
import unittest
from contextlib import closing
from http.client import HTTPConnection
from threading import Thread
from aegis_alert_lab import sandbox
from aegis_spike_lab import seed, HOST
from analysis.aegis_baseline import assess
from dashboard.operator import session
from database import alert_repository as repo
from detection.aegis_spike import finding, RULE


class SpikeTests(unittest.TestCase):
    def test_limit(self):
        with sandbox() as path:
            self.assertEqual(seed(path,20)["alerts"],[])

    def test_insufficient(self):
        for changes in (dict(days=2),dict(active=19),dict(ready=False),dict(current_seconds=239)):
            b=dict(ready=True,current_seconds=300,days=3,active=30,current=100,limit=20)
            b.update(changes)
            self.assertIsNone(finding(b,"Internal"))

    def test_demo_only(self):
        with self.assertRaises(ValueError), session(live=True,demo_seed=seed):
            self.fail()

    def test_window(self):
        with sandbox() as p, self.assertRaises(ValueError):
            assess(HOST,path=p,completed_window=("2025-01-01T00:00Z","2025-01-02T00:00Z"))

    def test_replay(self):
        with sandbox() as path:
            result=seed(path)
            alert,=result["alerts"]
            b=assess(HOST,result["window_end"],path)
            self.assertEqual(finding(b,"Internal"),alert)
            self.assertEqual((b["active"],b["median"],b["current"],b["limit"]),(30,10,100,20))
            repo.save_detection_run(result)
            self.assertEqual(repo.get_alert(alert["alert_id"])["observation_count"],1)
        self.assertFalse(path.exists())

    def test_review(self):
        saved=[]
        http=self.enterContext(session(demo_seed=lambda p:saved.append(seed(p))))
        thread=Thread(target=http.serve_forever,args=(.02,),daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(http.shutdown)
        def call(route, note=None):
            headers={"Authorization":"Bearer "+http.token,"Content-Type":"application/json",
                     "Origin":f"http://127.0.0.1:{http.server_port}"}
            with closing(HTTPConnection("127.0.0.1",http.server_port,timeout=5)) as client:
                client.request("POST" if note else "GET",route,json.dumps({"note":note}) if note else None,headers)
                response=client.getresponse()
                self.assertEqual(response.status,200)
                return json.loads(response.read())
        overview=call("/api/overview")
        alert=overview["priority_alert"]
        self.assertEqual(alert["rule_id"],RULE)
        self.assertEqual(overview["totals"]["total_packets"],400)
        prefix="/operator/"+alert["alert_id"]+"/"
        call(prefix+"acknowledge","Check peers")
        call(prefix+"resolve","Controlled lab")
        repo.save_detection_run(saved[0])
        self.assertEqual(len(call(prefix+"history")["events"]),2)
        record=call("/api/alerts/"+alert["alert_id"])
        self.assertEqual(record["status"],"Resolved")
        self.assertEqual(record["evidence"]["current"],100)
