import json
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from threading import Thread
from unittest.mock import patch

from dashboard import operator as op
from database import db_manager


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.http=self.enterContext(op.session())
        t=Thread(target=self.http.serve_forever,args=(.02,),daemon=True)
        t.start()
        self.addCleanup(t.join)
        self.addCleanup(self.http.shutdown)
        self.id=self.get("/api/overview")["priority_alert"]["alert_id"]
        self.prefix="/operator/"+self.id+"/"

    def call(self,path,body=None,override=None):
        headers={}
        if body is not None:
            headers={"Authorization":"Bearer "+self.http.token,"Content-Type":"application/json",
                     "Origin":f"http://127.0.0.1:{self.http.server_port}"}
            headers.update(override or {})
        with closing(HTTPConnection("127.0.0.1",self.http.server_port,timeout=4)) as c:
            c.request("GET" if body is None else "POST",path,body,headers)
            r=c.getresponse()
            return r.status,r.read()

    def get(self,path):
        code,body=self.call(path)
        self.assertEqual(code,200)
        return json.loads(body)

    def post(self,action="acknowledge",note="Checked sample",headers=None):
        return self.call(self.prefix+action,json.dumps({"note":note}),headers)[0]

    def events(self):
        return self.get(self.prefix+"history")["events"]

    def test_history(self):
        self.assertEqual(self.events(),[])
        self.assertEqual(self.post(),200)
        self.assertIsNone(self.get("/api/overview")["priority_alert"])
        self.assertEqual(self.post("resolve","Synthetic test complete"),200)
        rows=self.events()
        self.assertEqual([r["current_status"] for r in rows],["Acknowledged","Resolved"])
        self.assertEqual(rows[1]["operator"],self.http.actor)
        self.assertEqual(rows[1]["note"],"Synthetic test complete")
        self.assertEqual(self.get("/api/alerts/"+self.id)["evidence"]["syn_packets"],100)

    def test_key(self):
        self.assertEqual(self.http.keyfile.stat().st_mode & 0o777,0o600)
        for path in ["/","/operator.js","/api/overview"]:
            code,body=self.call(path)
            self.assertEqual(code,200)
            self.assertNotIn(self.http.token.encode(),body)
        self.assertEqual(self.post(headers={"Authorization":""}),403)
        self.assertEqual(self.events(),[])

    def test_origin(self):
        self.assertEqual(self.post(headers={"Origin":"http://example.invalid"}),403)
        self.assertEqual(self.events(),[])

    def test_notes(self):
        for n in ["  ","x"*301,False]:
            self.assertEqual(self.post(note=n),400)
        self.assertEqual(self.events(),[])

    def test_rollback(self):
        with patch.object(op,"SCHEMA","INVALID SQL"):
            self.assertEqual(self.post(),503)
        self.assertEqual(self.get("/api/alerts/"+self.id)["status"],"New")
        self.assertEqual(self.events(),[])

    def test_race(self):
        self.assertEqual(self.post("resolve"),409)
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(self.post,["acknowledge"]*2)),[200,409])
        self.assertEqual(len(self.events()),1)

    def test_persistence_on_disposable_copy(self):
        # db_manager is redirected by the outer sandbox. Pin it to that same file.
        with patch.object(db_manager,"DATABASE_PATH",self.http.path):
            with op.session(live=True) as first:
                self.assertEqual(first.path,self.http.path)
                self.assertTrue(op.change(first.path,self.id,"acknowledge",first.actor,"Verified"))
            self.assertFalse(first.keyfile.exists())
            with op.session(live=True) as second:
                self.assertNotEqual(first.token,second.token)
                self.assertEqual(op.history(second.path,self.id)[0]["note"],"Verified")
