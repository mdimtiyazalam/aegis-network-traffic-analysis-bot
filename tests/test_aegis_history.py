import sqlite3
import unittest
from contextlib import closing
from tempfile import TemporaryDirectory
from pathlib import Path
from analysis.aegis_history import history, WINDOWS

class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.path=Path(self.enterContext(TemporaryDirectory()))/"test.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""CREATE TABLE packets(timestamp,source_ip,destination_ip,protocol,packet_size);
                CREATE TABLE detection_runs(recorded_at);
                INSERT INTO detection_runs VALUES ('2026-12-24T09:59:15Z');""")
            db.executemany("INSERT INTO packets VALUES (?,?,?,?,?)",[
                ("2026-12-24T09:00:00Z","192.0.2.1","192.0.2.2","TCP",60),
                ("2026-12-24T14:35:00+05:30","192.0.2.2","192.0.2.1","TCP",90),
                ("2026-12-24T09:59:59.999999Z",None,None,"ARP",42),
                ("2026-12-24T10:00:00Z","192.0.2.1","192.0.2.3","UDP",20)])
    def report(self,**kw):
        return history(60,"2026-12-24T10:00:00Z",path=self.path,**kw)
    def test_boundaries(self):
        r=self.report()
        self.assertEqual([b["packets"] for b in r["buckets"]],[1,1]+[0]*9+[1])
        self.assertEqual(r["bytes"],192)
        self.assertEqual(r["protocols"],{"TCP":2,"ARP":1})
    def test_host(self):
        r=self.report(host="192.0.2.1")
        self.assertEqual(r["packets"],2)
        self.assertEqual(r["peers"],{"192.0.2.2":2})
        self.assertEqual((r["hosts"][0]["sent"],r["hosts"][0]["received"]),(1,1))
    def test_empty_host(self):
        r=self.report(host="192.0.2.99")
        self.assertEqual(r["global_runs"],1)
        self.assertIsNone(r["peak"])
    def test_ranges(self):
        for minutes,width in WINDOWS.items():
            self.assertEqual(len(history(minutes,path=self.path)["buckets"]),minutes//width)
    def test_invalid(self):
        for kw in [{"host":"bad"},{"minutes":0},{"end":"2026-12-24"}]:
            with self.assertRaises(ValueError):
                history(path=self.path,**kw)
    def test_read_only(self):
        before=self.path.read_bytes()
        self.report()
        self.assertEqual(before,self.path.read_bytes())
        missing=self.path.with_name("absent.db")
        with self.assertRaises(sqlite3.Error):
            history(path=missing)
        self.assertFalse(missing.exists())
    def test_ipv6_self(self):
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("INSERT INTO packets VALUES ('2026-12-24T09:30:00Z','::1','::1','UDP',60)")
        r=self.report(host="0:0:0:0:0:0:0:1")
        self.assertEqual(r["hosts"][0]["packets"],1)
        self.assertEqual(r["peers"],{})
