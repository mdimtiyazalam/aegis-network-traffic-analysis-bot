"""Temporary alert workflow. No service installation or live database writes."""
import argparse
import re
import secrets
import sqlite3
from contextlib import closing, contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path

from aegis_alert_lab import DemoHandler, sandbox, sample, repo

STEPS = {"acknowledge": ("New", "Acknowledged"), "resolve": ("Acknowledged", "Resolved")}
SCRIPT = Path(__file__).with_name("aegis_triage_lab.js")


class TriageHandler(DemoHandler):
    def send_body(self, body, mime, status=200):
        if mime.startswith("text/html"):
            marker = b"</head>"
            extra = ('<meta name="triage-token" content="'+self.server.token+'">'
                     '<script defer src="/triage.js"></script>').encode()
            body = body.replace(marker, extra+marker)
            body = body.replace("Local · Read-only".encode(), b"Temporary alert lab")
        super().send_body(body, mime, status)

    def do_GET(self):
        if self.path == "/triage.js" and self.local_host():
            return self.send_body(SCRIPT.read_bytes(), "text/javascript; charset=utf-8")
        super().do_GET()

    def do_POST(self):
        self.close_connection = True
        host = self.headers.get("Host", "")
        if (not self.local_host() or
                self.headers.get_all("Origin") != ["http://"+host] or
                self.headers.get_all("X-Aegis-Lab") != [self.server.token]):
            return self.send_json({"error": "Refresh the demo page."}, 403)
        if self.headers.get("Transfer-Encoding") or self.headers.get_all("Content-Length", ["0"]) != ["0"]:
            return self.send_json({"error": "Unexpected request body."}, 400)
        match = re.fullmatch(r"/triage/([0-9a-f]{64})/(acknowledge|resolve)", self.path)
        if not match or match[1] != self.server.sample_id:
            return self.send_json({"error": "Unknown demo action or alert."}, 404)
        old, new = STEPS[match[2]]
        try:
            # One conditional write protects against duplicate clicks and stale tabs.
            with closing(sqlite3.connect(self.server.demo_uri, uri=True, timeout=3)) as db, db:
                changed = db.execute("""UPDATE alerts SET status=?, status_updated_at=?
                    WHERE alert_id=? AND status=?""", (new, repo.utc_now(), match[1], old)).rowcount
        except sqlite3.Error:
            return self.send_json({"error": "Demo database unavailable."}, 503)
        if not changed:
            return self.send_json({"error": "Status changed. Close and inspect again."}, 409)
        self.send_json({"status": new})


@contextmanager
def triage_lab(port=0):
    with sandbox() as path:
        result = sample(path)
        if result["summary"]["rule_counts"] != {"HIGH_TCP_SYN_ACTIVITY": 1}:
            raise RuntimeError("Unexpected sample. Check lab settings.")
        repo.save_detection_run(result)
        with ThreadingHTTPServer(("127.0.0.1", port), TriageHandler) as http:
            http.daemon_threads = False
            http.token = secrets.token_hex(32)
            http.sample_id = result["alerts"][0]["alert_id"]
            http.demo_uri = path.resolve().as_uri()+"?mode=rw"
            yield http


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8081)
    with triage_lab(parser.parse_args().port) as http:
        print(f"Synthetic triage lab   http://127.0.0.1:{http.server_port}/", flush=True)
        print("Security alerts → Inspect. Ctrl+C removes the temporary database.", flush=True)
        try:
            http.serve_forever()
        except KeyboardInterrupt:
            pass
