"""Local, read-only dashboard for the network traffic analysis bot."""

import argparse
import json
import re
import sqlite3

from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from analysis.noesis_summary import summarize
from agent.heartbeat import health
from config import settings
from database import db_manager


ROOT = Path(__file__).resolve().parent

ASSETS = {
    "/static/aegis-red.svg": ("static/aegis-red.svg", "image/svg+xml"),
    "/static/aegis-teal.svg": ("static/aegis-teal.svg", "image/svg+xml"),

    "/static/history.js": ("static/history.js", "text/javascript; charset=utf-8"),
    "/static/history.css": ("static/history.css", "text/css; charset=utf-8"),
    "/static/noesis.js": ("static/noesis.js", "text/javascript; charset=utf-8"),
    "/static/noesis.css": ("static/noesis.css", "text/css; charset=utf-8"),
    "/static/noesis.png": ("static/noesis.png", "image/png"),
    "/": (
        "templates/index.html",
        "text/html; charset=utf-8"
    ),
    "/static/dashboard.css": (
        "static/dashboard.css",
        "text/css; charset=utf-8"
    ),
    "/static/dashboard.js": (
        "static/dashboard.js",
        "text/javascript; charset=utf-8"
    )
}

SEVERITIES = ("High", "Medium", "Low")
STATUSES = ("New", "Acknowledged", "Resolved")


# 1. Open the existing database in read-only mode

def read_connection():

    path = Path(db_manager.DATABASE_PATH).resolve()

    connection = sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
        timeout=settings.DATABASE_TIMEOUT
    )

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA query_only = ON")

    return connection


def rows(connection, query, params=()):

    return [
        dict(row)
        for row in connection.execute(query, params)
    ]


def decode_alert(row):

    record = dict(row)

    record["evidence"] = json.loads(
        record.pop("evidence_json")
    )

    return record


# 2. Dashboard overview snapshot

def priority_alert(connection):
    """First new finding by severity, then recency, independent of UI filters."""
    for severity in SEVERITIES:
        row = connection.execute("""
            SELECT alert_id, rule_id, title, severity, host, status, subject,
                   window_start, window_end, evidence_json
            FROM alerts WHERE status = 'New' AND severity = ?
            ORDER BY last_recorded_at DESC, alert_id ASC LIMIT 1
        """, (severity,)).fetchone()
        if row:
            record = dict(row)
            try:
                evidence = json.loads(record.pop("evidence_json"))
            except (ValueError, TypeError):
                evidence = {}
            record["evidence"] = {k: v for k, v in evidence.items()
                                  if isinstance(v, (int, float, str))} if isinstance(evidence, dict) else {}
            return record
    return None


def get_overview():

    with closing(read_connection()) as connection, connection:

        connection.execute("BEGIN")

        totals = dict(connection.execute("""
            SELECT
                COUNT(*) AS total_packets,
                COALESCE(SUM(packet_size), 0) AS total_bytes,
                MAX(timestamp) AS last_packet_at
            FROM packets
        """).fetchone())

        totals["total_runs"] = connection.execute(
            "SELECT COUNT(*) FROM detection_runs"
        ).fetchone()[0]

        totals["total_alerts"] = 0

        severity_counts = dict.fromkeys(SEVERITIES, 0)

        status_counts = dict.fromkeys(STATUSES, 0)

        new_high = 0
        for row in connection.execute("""
            SELECT severity, status, COUNT(*) AS count
            FROM alerts
            GROUP BY severity, status
        """):

            totals["total_alerts"] += row["count"]

            severity_counts[row["severity"]] += row["count"]

            status_counts[row["status"]] += row["count"]
            if row["severity"] == "High" and row["status"] == "New":
                new_high += row["count"]

        priority = priority_alert(connection) if status_counts["New"] else None
        protocols = rows(connection, """
            SELECT
                protocol,
                COUNT(*) AS packet_count,
                SUM(packet_size) AS total_bytes
            FROM packets
            GROUP BY protocol
            ORDER BY packet_count DESC, protocol ASC
        """)

        packets = rows(connection, """
            SELECT
                id,
                timestamp,
                source_ip,
                destination_ip,
                protocol,
                source_port,
                destination_port,
                packet_size
            FROM packets
            ORDER BY id DESC
            LIMIT 100
        """)

        runs = rows(connection, """
            SELECT
                run_id,
                recorded_at,
                window_start,
                window_end,
                analyzed_packets,
                total_alerts
            FROM detection_runs
            WHERE result_json NOT LIKE '%host_baseline_review%'
            ORDER BY recorded_at DESC, run_id ASC
            LIMIT 30
        """)

        latest = None

        if runs:

            row = connection.execute(
                """
                SELECT result_json
                FROM detection_runs
                WHERE run_id = ?
                """,
                (runs[0]["run_id"],)
            ).fetchone()

            result = json.loads(row["result_json"])

            latest = {
                **runs[0],
                "summary": result["summary"]
            }

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "monitored_network": settings.LAB_NETWORK,
        "capture_interface": settings.CAPTURE_INTERFACE,
        "totals": totals,
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "new_high": new_high,
        "priority_alert": priority,
        "protocol_distribution": protocols,
        "recent_packets": packets,
        "recent_runs": runs,
        "latest_run": latest
    }


# 3. Alert filtering and record inspection

def get_alerts(status=None, severity=None, limit=100):

    if status is not None and status not in STATUSES:
        raise ValueError("Invalid alert status.")

    if severity is not None and severity not in SEVERITIES:
        raise ValueError("Invalid severity.")

    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError(
            "Limit must be an integer between 1 and 100."
        )

    clauses = []
    params = []

    if status is not None:
        clauses.append("status = ?")
        params.append(status)

    if severity is not None:
        clauses.append("severity = ?")
        params.append(severity)

    where = (
        " WHERE " + " AND ".join(clauses)
        if clauses
        else ""
    )

    params.append(limit)

    with closing(read_connection()) as connection:

        records = connection.execute(
            "SELECT * FROM alerts" + where
            + " ORDER BY last_recorded_at DESC, alert_id ASC LIMIT ?",
            params
        )

        return [
            decode_alert(row)
            for row in records
        ]


def get_record(kind, identifier):

    if re.fullmatch(r"[0-9a-f]{64}", identifier) is None:
        raise ValueError("Invalid record identifier.")

    with closing(read_connection()) as connection:

        if kind == "alerts":

            row = connection.execute(
                "SELECT * FROM alerts WHERE alert_id = ?",
                (identifier,)
            ).fetchone()

            return decode_alert(row) if row else None

        if kind == "runs":

            row = connection.execute(
                "SELECT * FROM detection_runs WHERE run_id = ?",
                (identifier,)
            ).fetchone()

            if row is None:
                return None

            record = dict(row)

            record["result"] = json.loads(
                record.pop("result_json")
            )

            return record

    raise ValueError("Invalid record type.")


# 4. Local HTTP routes and security headers

class DashboardHandler(BaseHTTPRequestHandler):

    def setup(self):

        self.request.settimeout(10)

        super().setup()

    def send_body(self, body, mime, status=200):

        self.send_response(status)

        self.send_header("Content-Type", mime)

        self.send_header("Content-Length", str(len(body)))

        self.send_header("Cache-Control", "no-store")

        self.send_header(
            "X-Content-Type-Options", "nosniff"
        )

        self.send_header("X-Frame-Options", "DENY")

        self.send_header(
            "Referrer-Policy", "no-referrer"
        )

        self.send_header(
            "Content-Security-Policy",

            "default-src 'none'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "connect-src 'self'; "
            "img-src 'self'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'none'"
        )

        self.end_headers()

        self.wfile.write(body)

    def send_json(self, data, status=200):

        self.send_body(
            json.dumps(
                data,
                allow_nan=False
            ).encode("utf-8"),

            "application/json; charset=utf-8",

            status
        )

    def local_host(self):

        headers = self.headers.get_all("Host", [])

        return len(headers) == 1 and re.fullmatch(
            r"(127\.0\.0\.1|localhost)(:[0-9]{1,5})?",
            headers[0],
            re.IGNORECASE
        ) is not None

    def do_GET(self):

        if not self.local_host():

            self.send_json(
                {"error": "Local host required."},
                403
            )

            return

        try:

            url = urlsplit(self.path)

            if url.scheme or url.netloc:
                raise ValueError("Invalid URL.")

            path = url.path

            # Serve explicitly permitted frontend files.

            if path in ASSETS:

                relative, mime = ASSETS[path]

                self.send_body(
                    (ROOT / relative).read_bytes(),
                    mime
                )

                return

            # Main overview API.

            if path == "/api/baseline":
                from analysis.aegis_baseline import assess, MIN_ACTIVE, MIN_DAYS, MIN_SECONDS
                query = parse_qs(url.query, keep_blank_values=True, max_num_fields=2,
                                 strict_parsing=True)
                if "host" not in query or any(
                        key not in ("host", "end") or len(values) != 1
                        or not 1 <= len(values[0]) <= 80
                        for key, values in query.items()):
                    raise ValueError
                try:
                    assessment = assess(query["host"][0], query.get("end", [None])[0])
                except OverflowError as exc:
                    raise ValueError from exc
                assessment.update(min_active=MIN_ACTIVE, min_days=MIN_DAYS,
                                  min_seconds=MIN_SECONDS)
                self.send_json(assessment)
                return

            if path in ("/api/history", "/api/report"):
                from analysis.aegis_history import history
                params = parse_qs(url.query, keep_blank_values=True, max_num_fields=3)
                if any(k not in ("minutes","host","end") or len(v)!=1 or len(v[0])>80
                       for k,v in params.items()):
                    raise ValueError
                try:
                    result = history(minutes=int(params.get("minutes", ["1440"])[0]),
                                     host=params.get("host", [None])[0],
                                     end=params.get("end", [None])[0],
                                     include_alerts=path == "/api/report")
                except OverflowError as exc:
                    raise ValueError from exc
                if path == "/api/report":
                    from analysis.aegis_report import render
                    body = render(result).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Disposition", 'attachment; filename="AEGIS-report.html"')
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_json(result)
                return

            if path == "/api/overview":

                snapshot = get_overview()
                snapshot["noesis"] = summarize(snapshot)
                snapshot["worker"] = health()
                self.send_json(snapshot)

                return

            # Filtered alert API.

            if path == "/api/alerts":

                values = parse_qs(
                    url.query,
                    keep_blank_values=True,
                    max_num_fields=6
                )

                if any(
                    key not in ("status", "severity", "limit")
                    or len(value) != 1
                    for key, value in values.items()
                ):
                    raise ValueError("Invalid alert filters.")

                self.send_json({
                    "alerts": get_alerts(
                        status=values.get(
                            "status", [""]
                        )[0] or None,

                        severity=values.get(
                            "severity", [""]
                        )[0] or None,

                        limit=int(
                            values.get("limit", ["100"])[0]
                        )
                    )
                })

                return

            # Individual alert and run inspection.

            match = re.fullmatch(
                r"/api/(alerts|runs)/([^/]+)",
                path
            )

            if match:

                record = get_record(*match.groups())

                if record is None:

                    self.send_json(
                        {"error": "Record not found."},
                        404
                    )

                else:

                    self.send_json(record)

                return

            self.send_json(
                {"error": "Not found."},
                404
            )

        except ValueError:

            self.send_json(
                {"error": "Invalid request."},
                400
            )

        except sqlite3.Error:

            self.send_json(
                {"error": "Database temporarily unavailable."},
                503
            )

        except OSError:

            self.send_json(
                {"error": "Dashboard resource unavailable."},
                500
            )

    def do_POST(self):

        self.send_json(
            {"error": "Dashboard is read-only."},
            405
        )

    do_PUT = do_POST
    do_PATCH = do_POST
    do_DELETE = do_POST


# 5. Start loopback-only dashboard

def main():

    parser = argparse.ArgumentParser(
        description="Local network dashboard"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=8080
    )

    args = parser.parse_args()

    if not 1 <= args.port <= 65535:

        parser.error("Port must be between 1 and 65535.")

    with ThreadingHTTPServer(
        ("127.0.0.1", args.port),
        DashboardHandler
    ) as server:

        print(
            f"Dashboard: http://127.0.0.1:{args.port}"
        )

        print(
            "Read-only mode. Press Ctrl+C to stop."
        )

        try:

            server.serve_forever()

        except KeyboardInterrupt:

            print("\nDashboard stopped.")


if __name__ == "__main__":

    main()
