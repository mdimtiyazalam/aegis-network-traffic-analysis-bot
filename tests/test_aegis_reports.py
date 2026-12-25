import unittest
import sqlite3
from contextlib import closing, chdir
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread
from pathlib import Path
from unittest.mock import patch
from aegis_alert_lab import sandbox, sample, repo
from analysis.aegis_report import render, main
from analysis.aegis_history import history
from dashboard.server import DashboardHandler


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.path = self.enterContext(sandbox())
        repo.save_detection_run(sample(self.path))

    def snapshot(self, **kwargs):
        return history(include_alerts=True, **kwargs)

    def test_report(self):
        d = self.snapshot(host="192.168.195.20")
        self.assertEqual((d["packets"], d["global_runs"], sum(d["findings"].values())), (100,1,1))
        page = render(d)
        for part in ("Synthetic demo","High TCP SYN activity","Medium","New","192.168.195.130",d["end"]):
            self.assertIn(part, page)

    def test_peer_scope(self):
        d = self.snapshot(host="192.168.195.130")
        self.assertEqual(d["packets"], 100)
        self.assertFalse(d["findings"])

    def test_end_excluded(self):
        with closing(sqlite3.connect(self.path)) as db:
            end = db.execute("SELECT first_recorded_at FROM alerts").fetchone()[0]
        self.assertFalse(self.snapshot(end=end)["findings"])

    def test_empty(self):
        self.assertIn("No matching packets", render(self.snapshot(host="192.168.195.99")))

    def test_escape(self):
        d = self.snapshot()
        d["protocols"] = {"<script>":100}
        self.assertIn("&lt;script&gt;",render(d))
        self.assertNotIn("<script>",render(d))

    def test_cli(self):
        before = self.path.read_bytes()
        with chdir(self.path.parent), patch("sys.argv",["report","--minutes","60"]), patch("builtins.print"):
            main()
            page, = Path("reports").glob("*.html")
            self.assertIn("High TCP SYN activity",page.read_text(encoding="utf-8"))
            self.assertEqual(page.stat().st_mode & 0o077,0)
        self.assertEqual(before,self.path.read_bytes())

    def test_download(self):
        http = self.enterContext(ThreadingHTTPServer(("127.0.0.1",0), DashboardHandler))
        thread = Thread(target=http.serve_forever,args=(.02,),daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(http.shutdown)
        for query, status in (("minutes=60",200),("host=bad",400),("minutes=60&minutes=15",400)):
            with closing(HTTPConnection("127.0.0.1",http.server_port,timeout=5)) as conn:
                conn.request("GET","/api/report?"+query)
                res = conn.getresponse()
                self.assertEqual(res.status,status)
                if status == 200:
                    self.assertEqual(res.getheader("Cache-Control"),"no-store")
                    self.assertIn("attachment",res.getheader("Content-Disposition"))
                    self.assertIn(b"High TCP SYN activity",res.read())
