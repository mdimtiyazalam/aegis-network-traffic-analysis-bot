"""Isolated AEGIS demonstration. Run in a dedicated Python process."""
import argparse
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from config import settings
from dashboard import server
from database import alert_repository as repo, db_manager
from detection.anomaly_detection import get_detection_analysis


class DemoHandler(server.DashboardHandler):
    def send_body(self, body, mime, status=200):
        if mime.startswith("text/html"):
            body = body.replace(b"<title>AEGIS</title>", b"<title>AEGIS | Synthetic demo</title>")
            body = body.replace(b"Traffic Analysis Bot", b"SYNTHETIC DEMO")
        super().send_body(body, mime, status)

    def log_message(self, *args):
        pass


@contextmanager
def sandbox():
    """Redirect project connections only within this process, then restore them."""
    with TemporaryDirectory(prefix="aegis-demo-") as folder:
        root = Path(folder)
        path = root / "synthetic.sqlite"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(Path(db_manager.SCHEMA_PATH).read_text(encoding="utf-8"))
        with patch.multiple(settings, DATABASE_PATH=path, DATABASE_DIRECTORY=root), \
             patch.multiple(db_manager, DATABASE_PATH=path, DATABASE_DIRECTORY=root), \
             patch.object(server, "health", return_value={"state": "unknown"}):
            with closing(db_manager.get_connection()) as db:
                if Path(db.execute("PRAGMA database_list").fetchone()[2]).resolve() != path.resolve():
                    raise RuntimeError("Unexpected database. Aborting demo.")
            yield path


def sample(path, count=100):
    """Insert packet metadata directly into the disposable file. No traffic is sent."""
    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(seconds=10)
    with closing(sqlite3.connect(path)) as db, db:
        db.executemany("""INSERT INTO packets
            (timestamp, source_ip, destination_ip, protocol, source_port,
             destination_port, packet_size, tcp_flags)
            VALUES (?, '192.168.195.20', '192.168.195.130', 'TCP', 52000, 443, 60, 'S')""",
            [((start + timedelta(milliseconds=100*i)).isoformat(),) for i in range(count)])
    return get_detection_analysis(start, end)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8081)
    args = parser.parse_args()
    with sandbox() as path:
        result = sample(path)
        if result["summary"]["rule_counts"] != {"HIGH_TCP_SYN_ACTIVITY": 1}:
            raise RuntimeError("Unexpected sample result. Check the thresholds and network settings.")
        repo.save_detection_run(result)
        with ThreadingHTTPServer(("127.0.0.1", args.port), DemoHandler) as http:
            print(f"SYNTHETIC DEMO   http://127.0.0.1:{http.server_port}/", flush=True)
            print("One Medium alert. Live heartbeat hidden. Ctrl+C closes the temporary demo.", flush=True)
            try:
                http.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
