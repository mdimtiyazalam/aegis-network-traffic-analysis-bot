"""Loopback-only operator dashboard. Defaults to disposable synthetic data."""
import argparse
import json
import os
import pwd
import re
import secrets
import sqlite3
from contextlib import closing, contextmanager, nullcontext
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from dashboard.server import DashboardHandler, ROOT
from database import db_manager, alert_repository as repo

STEPS = {"acknowledge": ("New", "Acknowledged"), "resolve": ("Acknowledged", "Resolved")}
SCHEMA = """CREATE TABLE IF NOT EXISTS aegis_status_history(
    event_id INTEGER PRIMARY KEY,
    alert_id TEXT NOT NULL REFERENCES alerts(alert_id),
    previous TEXT NOT NULL, current_status TEXT NOT NULL,
    changed_at TEXT NOT NULL, operator TEXT NOT NULL, note TEXT NOT NULL,
    CHECK ((previous='New' AND current_status='Acknowledged')
        OR (previous='Acknowledged' AND current_status='Resolved')),
    UNIQUE(alert_id,previous)
)"""


def change(path, key, action, actor, note):
    old, new = STEPS[action]
    if not isinstance(note, str) or not 1 <= len(note.strip()) <= 300:
        raise ValueError("Enter a review note of 1 to 300 characters.")
    with closing(sqlite3.connect(path.as_uri()+"?mode=rw", uri=True, timeout=4)) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        stamp = repo.utc_now()
        count = db.execute("UPDATE alerts SET status=?, status_updated_at=? "
                           "WHERE alert_id=? AND status=?", (new, stamp, key, old)).rowcount
        if count != 1:
            return False
        db.execute(SCHEMA)
        db.execute("INSERT INTO aegis_status_history "
                   "(alert_id,previous,current_status,changed_at,operator,note) VALUES (?,?,?,?,?,?)",
                   (key, old, new, stamp, actor, note.strip()))
    return True


def history(path, key):
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=4)) as db:
        db.row_factory = sqlite3.Row
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                          "AND name='aegis_status_history'").fetchone():
            return []
        return [dict(row) for row in db.execute(
            "SELECT previous,current_status,changed_at,operator,note "
            "FROM aegis_status_history WHERE alert_id=? ORDER BY event_id", (key,))]


class OperatorHandler(DashboardHandler):
    def log_message(self, *args):
        pass

    def send_body(self, body, mime, status=200):
        if mime.startswith("text/html"):
            body = body.replace(b"</head>", b'<script defer src="/operator.js"></script></head>')
            body = body.replace("Local · Read-only".encode(), b"Local operator session")
            if self.server.demo:
                body = body.replace(b"Traffic Analysis Bot", b"SYNTHETIC DEMO")
                body = body.replace(b"<title>AEGIS</title>", b"<title>AEGIS | Synthetic demo</title>")
        super().send_body(body, mime, status)

    def do_GET(self):
        if self.local_host() and self.path == "/operator.js":
            return self.send_body((ROOT/"static/operator.js").read_bytes(), "text/javascript; charset=utf-8")
        match = re.fullmatch(r"/operator/([a-f0-9]{64})/history", self.path)
        if self.local_host() and match:
            try:
                return self.send_json({"events": history(self.server.path, match[1])})
            except sqlite3.Error:
                return self.send_json({"error":"History unavailable."}, 503)
        super().do_GET()

    def do_POST(self):
        self.close_connection = True
        h = self.headers
        auth = h.get_all("Authorization", [])
        if (not self.local_host() or h.get_all("Origin") != ["http://"+h.get("Host","")]
                or len(auth) != 1 or not auth[0].isascii()
                or not secrets.compare_digest(auth[0], "Bearer "+self.server.token)):
            return self.send_json({"error":"Check your operator key and local dashboard address."},403)
        match = re.fullmatch(r"/operator/([a-f0-9]{64})/(acknowledge|resolve)", self.path)
        if not match:
            return self.send_json({"error":"Unknown action."},404)
        lengths = h.get_all("Content-Length", [])
        if ("Transfer-Encoding" in h or h.get_all("Content-Type") != ["application/json"]
                or len(lengths)!=1 or not re.fullmatch(r"[0-9]{1,4}", lengths[0])
                or not 1 <= int(lengths[0]) <= 4096):
            return self.send_json({"error":"Invalid request."},400)
        try:
            raw = self.rfile.read(int(lengths[0]))
            data = json.loads(raw.decode("utf-8"))
            if len(raw)!=int(lengths[0]) or type(data) is not dict or set(data)!={"note"}:
                raise ValueError
            changed = change(self.server.path, match[1], match[2], self.server.actor, data["note"])
        except (ValueError, RecursionError):
            return self.send_json({"error":"Enter a valid note of 1 to 300 characters."},400)
        except sqlite3.Error:
            return self.send_json({"error":"Could not save the status and history. Check the database."},503)
        if not changed:
            return self.send_json({"error":"Alert missing or status changed. Reopen the alert."},409)
        self.send_json({"status":STEPS[match[2]][1]})


@contextmanager
def session(port=0, live=False, *, demo_seed=None):
    if live and demo_seed is not None:
        raise ValueError("Synthetic fixtures require an isolated session")
    if live:
        storage = nullcontext(Path(db_manager.DATABASE_PATH).resolve(strict=True))
    else:
        from aegis_alert_lab import sandbox, sample
        storage = sandbox()
    with storage as path, TemporaryDirectory(prefix="aegis-key-") as folder:
        if not live and demo_seed is not None:
            demo_seed(path)
        elif not live:
            result = sample(path)
            if result["summary"]["rule_counts"]!={"HIGH_TCP_SYN_ACTIVITY":1}:
                raise RuntimeError("Unexpected synthetic result.")
            repo.save_detection_run(result)
        with ThreadingHTTPServer(("127.0.0.1",port),OperatorHandler) as http:
            http.daemon_threads=False
            http.demo=not live
            http.path=path.resolve()
            http.actor=pwd.getpwuid(os.getuid()).pw_name
            http.token=secrets.token_urlsafe(32)
            http.keyfile=Path(folder)/"operator.key"
            http.keyfile.touch(mode=0o600,exist_ok=False)
            http.keyfile.write_text(http.token+"\n",encoding="ascii")
            yield http


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port",type=int,default=8082)
    parser.add_argument("--live",action="store_true",help="Allow status updates to the configured live database.")
    args=parser.parse_args()
    with session(args.port,args.live) as http:
        print("LIVE DATABASE" if args.live else "SYNTHETIC DEMO",f"http://127.0.0.1:{http.server_port}/")
        print("Private session key file:",http.keyfile,flush=True)
        try:
            http.serve_forever()
        except KeyboardInterrupt:
            pass
