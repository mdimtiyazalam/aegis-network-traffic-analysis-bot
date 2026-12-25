"""Check the demo HTTP workflow on an automatically assigned loopback port."""
import json
import unittest
from contextlib import closing
from http.client import HTTPConnection
from threading import Thread
from concurrent.futures import ThreadPoolExecutor

from aegis_triage_lab import triage_lab


class TriageLabTests(unittest.TestCase):
    def setUp(self):
        self.lab = self.enterContext(triage_lab())
        thread = Thread(target=self.lab.serve_forever, args=(.025,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.lab.shutdown)
        self.headers = {"Origin":f"http://127.0.0.1:{self.lab.server_port}",
                        "X-Aegis-Lab": self.lab.token}
        self.path = "/triage/"+self.lab.sample_id+"/"

    def call(self, path, verb="GET", headers=None, body=None):
        with closing(HTTPConnection("127.0.0.1", self.lab.server_port, timeout=5)) as conn:
            conn.request(verb, path, body=body, headers=self.headers if headers is None else headers)
            response = conn.getresponse()
            return response.status, response.read()

    def get(self, path="/api/overview"):
        code, raw = self.call(path)
        self.assertEqual(code, 200)
        return json.loads(raw)

    def post(self, action):
        return self.call(self.path+action, "POST")[0]

    def test_controls(self):
        page = self.call("/")[1]
        self.assertIn(self.lab.token.encode(), page)
        self.assertIn(b"SYNTHETIC DEMO", page)
        self.assertIn(b"/triage.js", page)
        self.assertIn(b"Acknowledge", self.call("/triage.js")[1])

    def test_lifecycle(self):
        endpoint = "/api/alerts/"+self.lab.sample_id
        before = self.get(endpoint)
        self.assertEqual(self.get()["priority_alert"]["status"],"New")
        for action, status in [("acknowledge","Acknowledged"),("resolve","Resolved")]:
            self.assertEqual(self.post(action),200)
            alert = self.get(endpoint)
            self.assertEqual(alert["status"],status)
            self.assertEqual(alert["evidence"],before["evidence"])
            self.assertEqual(self.get("/api/alerts?status="+status)["alerts"],[alert])
            snapshot = self.get()
            self.assertIsNone(snapshot["priority_alert"])
            self.assertEqual(snapshot["totals"]["total_alerts"],1)
            self.assertEqual(snapshot["status_counts"][status],1)
            self.assertEqual(snapshot["status_counts"]["New"],0)
        self.assertEqual(self.post("acknowledge"),409)

    def test_no_skips(self):
        self.assertEqual(self.post("resolve"),409)
        self.assertEqual(self.get()["status_counts"]["New"],1)

    def test_two_tabs(self):
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(self.post,["acknowledge"]*2)),[200,409])

    def test_request_checks(self):
        path = self.path+"acknowledge"
        for headers in [{},dict(self.headers,Origin="http://example.invalid"),
                        dict(self.headers, **{"X-Aegis-Lab":"wrong"})]:
            self.assertEqual(self.call(path,"POST",headers)[0],403)
        self.assertEqual(self.call(path,"GET")[0],404)
        self.assertEqual(self.call(path,"POST",body="data")[0],400)
        self.assertEqual(self.post("delete"),404)
        self.assertEqual(self.get()["status_counts"]["New"],1)
