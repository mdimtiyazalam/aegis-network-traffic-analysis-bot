import json
import unittest
from contextlib import closing
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread
from aegis_alert_lab import sandbox
from dashboard.server import DashboardHandler
from database import db_manager


class HistoryDashboardTests(unittest.TestCase):
    def setUp(self):
        self.path=self.enterContext(sandbox())
        with closing(db_manager.get_connection()) as db,db:
            db.executemany("INSERT INTO packets(timestamp,source_ip,destination_ip,protocol,packet_size) VALUES (?,?,?,?,?)",
                [("2026-12-24T09:30:00Z","192.168.195.20",dst,proto,60)
                 for dst,proto in [("192.168.195.130","ICMP"),("192.168.195.20","ARP"),("192.168.195.255","UDP")]])
        self.http=self.enterContext(ThreadingHTTPServer(("127.0.0.1",0),DashboardHandler))
        t=Thread(target=self.http.serve_forever,args=(.02,),daemon=True)
        t.start()
        self.addCleanup(t.join)
        self.addCleanup(self.http.shutdown)

    def get(self,params="",code=200):
        with closing(HTTPConnection("127.0.0.1",self.http.server_port,timeout=5)) as c:
            c.request("GET","/api/history?end=2026-12-24T10:00:00Z"+params)
            response=c.getresponse()
            self.assertEqual(response.status,code)
            return json.loads(response.read())

    def test_same_ip(self):
        d=self.get("&host=192.168.195.20")
        h=d["hosts"][0]
        self.assertEqual((d["packets"],h["sent"],h["received"],h["same_ip"]),(3,3,1,1))
        self.assertEqual(d["peers"],{"192.168.195.130":1})

    def test_broadcast(self):
        d=self.get()
        self.assertEqual(d["packets"],3)
        self.assertEqual(len(d["hosts"]),2)
        self.assertEqual(d["protocols"]["UDP"],1)
        self.get("&host=192.168.195.255",400)

    def test_validation(self):
        for param in ["&host=bad","&minutes=3","&host=x&host=y","&end=bad","&file=foo"]:
            self.get(param,400)

    def test_fixed_interval(self):
        before=self.path.read_bytes()
        self.assertEqual(self.get("&minutes=60")["peak"]["packets"],3)
        self.assertIsNone(self.get("&minutes=15")["peak"])
        self.assertEqual(before,self.path.read_bytes())
