import json
import unittest
from contextlib import closing
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.parse import urlencode
from unittest.mock import patch

from aegis_alert_lab import sandbox
from dashboard.server import DashboardHandler

HOST = "192.168.195.20"


class BaselinePanelTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(sandbox())
        self.http = self.enterContext(ThreadingHTTPServer(("127.0.0.1",0), DashboardHandler))
        thread = Thread(target=self.http.serve_forever,args=(.02,),daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.http.shutdown)

    def fetch(self, query, code=200, method="GET"):
        with closing(HTTPConnection("127.0.0.1",self.http.server_port,timeout=5)) as conn:
            conn.request(method,"/api/baseline?"+query)
            response=conn.getresponse()
            self.assertEqual(response.status,code)
            return json.loads(response.read())

    def test_pinned(self):
        d=self.fetch(urlencode(dict(host=HOST,end="2026-12-25T12:45:01+05:30")))
        self.assertEqual(d["target"],"2026-12-25T07:10:00+00:00")
        self.assertEqual(d["host"], HOST)

    def test_learning(self):
        d=self.fetch("host="+HOST)
        self.assertFalse(d["ready"])
        self.assertEqual(d["missing"],2016)
        self.assertNotIn("limit",d)

    def test_invalid(self):
        for query in ("","host=bad","host="+HOST+"&host="+HOST,
                      "host="+HOST+"&end=bad","host="+HOST+"&path=x"):
            self.fetch(query,400)

    def test_read_only(self):
        self.fetch("host="+HOST,405,"POST")

    def test_thresholds(self):
        with patch("analysis.aegis_baseline.assess",return_value={"ready":True,"limit":20}):
            d=self.fetch("host="+HOST)
            self.assertEqual((d["min_days"],d["min_active"],d["min_seconds"],d["limit"]),
                             (3,20,240,20))
