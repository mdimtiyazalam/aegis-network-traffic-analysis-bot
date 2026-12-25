import sqlite3
import unittest
from contextlib import closing
from datetime import datetime,timezone,timedelta
from aegis_alert_lab import sandbox
from analysis.aegis_baseline import STEP, assess, compare, coverage

START = datetime(2026,12,21,tzinfo=timezone.utc)
HOST = "192.168.195.20"


class BaselineTests(unittest.TestCase):
    def test_overlap(self):
        t = START
        self.assertEqual(coverage(t,t+2*STEP,[(t,t+STEP),(t,t+STEP),
            (t+timedelta(seconds=200),t+timedelta(seconds=400))]),[300,100])

    def test_clip(self):
        self.assertEqual(coverage(START,START+STEP,[(START-STEP,START+2*STEP)]),[300])

    def test_gap(self):
        d = compare(START,[0,239,240,300],[500,100,0,2])
        self.assertEqual((d["missing"],d["quiet"],d["active"]),(1,1,0))
        self.assertFalse(d["ready"])

    def test_single_day(self):
        self.assertFalse(compare(START,[300]*40,[12]*40)["ready"])

    def fixture(self, current, seconds=300):
        return compare(START,[300]*864+[seconds],([10]*10+[0]*278)*3+[current])

    def test_spike_excluded_from_training(self):
        d = self.fixture(1000)
        self.assertEqual((d["median"], d["mad"],d["active"]),(10,0,30))
        self.assertTrue(d["state"].startswith("Review"))

    def test_equal_limit(self):
        self.assertTrue(self.fixture(20)["state"].startswith("No packet-count"))

    def test_partial_current(self):
        self.assertTrue(self.fixture(1000,239)["state"].startswith("Insufficient"))

    def test_quiet(self):
        self.assertTrue(self.fixture(0)["state"].startswith("No matching"))

    def test_invalid(self):
        with self.assertRaises(ValueError):
            assess("bad")

    def test_readonly_boundaries(self):
        with sandbox() as path:
            t = START.isoformat()
            end = (START+STEP).isoformat()
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("INSERT INTO detection_runs VALUES(?,?,?,?,?,?,?)",("run",end,t,end,1,0,"{}"))
                db.executemany("INSERT INTO packets(timestamp,source_ip,destination_ip,protocol,packet_size) VALUES(?,?,?,?,?)",
                               [(x,HOST,HOST,"ARP",42) for x in [t,end]])
            before = path.read_bytes()
            d = assess(HOST,START+STEP+timedelta(seconds=30),path)
            self.assertEqual((d["current"],d["current_seconds"],d["history"]),(1,300,2016))
            self.assertEqual(path.read_bytes(),before)
