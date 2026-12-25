"""Persistent, transactional storage for detection runs and alerts."""

import hashlib
import json

from contextlib import closing
from datetime import datetime, timezone

from analysis.flow_analysis import validate_flow_window

from database import db_manager


STATUSES = (
    "New",
    "Acknowledged",
    "Resolved"
)

SEVERITIES = (
    "High",
    "Medium",
    "Low"
)


def utc_now():

    return datetime.now(
        timezone.utc
    ).isoformat(
        timespec="microseconds"
    )


def canonical_json(value):

    return json.dumps(
        value,

        sort_keys=True,

        separators=(",", ":"),

        allow_nan=False
    )


def get_connection():

    connection = db_manager.get_connection()

    connection.execute(
        "PRAGMA foreign_keys = ON"
    )

    return connection


# 1. Validate detection results before writing

def validate_detection_result(result):

    if not isinstance(result, dict) or result.get(
        "analysis_type"
    ) != "network_anomaly_detection":

        raise ValueError(
            "A detection analysis result is required."
        )

    required = (
        "window_start",
        "window_end",
        "window_duration_seconds",
        "alerts",
        "summary"
    )

    if any(key not in result for key in required):

        raise ValueError(
            "Missing detection result field."
        )

    duration = validate_flow_window(
        result["window_start"],
        result["window_end"]
    )

    if duration != result["window_duration_seconds"]:

        raise ValueError(
            "Inconsistent detection window."
        )

    alerts = result["alerts"]

    summary = result["summary"]

    if not isinstance(alerts, list):

        raise ValueError(
            "Alerts must be a list."
        )

    if not isinstance(summary, dict):

        raise ValueError(
            "Invalid detection summary."
        )

    for name in (
        "total_alerts",
        "analyzed_packets"
    ):

        if (
            type(summary.get(name)) is not int
            or summary[name] < 0
        ):

            raise ValueError(
                f"Invalid summary counter: {name}"
            )

    if summary["total_alerts"] != len(alerts):

        raise ValueError(
            "Alert count mismatch."
        )

    identifiers = set()

    for alert in alerts:

        if not isinstance(alert, dict):

            raise ValueError(
                "Invalid alert record."
            )

        fields = (
            "rule_id",
            "host",
            "subject",
            "window_start",
            "window_end",
            "host_scope",
            "severity",
            "title",
            "description",
            "alert_id"
        )

        if any(
            not isinstance(alert.get(field), str)
            or not alert[field].strip()
            for field in fields
        ):

            raise ValueError(
                "Missing or invalid alert field."
            )

        if alert["severity"] not in SEVERITIES:

            raise ValueError(
                "Invalid alert severity."
            )

        if not isinstance(alert.get("evidence"), dict):

            raise ValueError(
                "Alert evidence must be a dictionary."
            )

        if (
            alert["window_start"] != result["window_start"]
            or alert["window_end"] != result["window_end"]
        ):

            raise ValueError(
                "Alert window mismatch."
            )

        identity = {
            field: alert[field]

            for field in (
                "rule_id",
                "host",
                "subject",
                "window_start",
                "window_end"
            )
        }

        expected_id = hashlib.sha256(
            json.dumps(
                identity,
                sort_keys=True
            ).encode("utf-8")
        ).hexdigest()

        if alert["alert_id"] != expected_id:

            raise ValueError(
                "Invalid alert identity."
            )

        if expected_id in identifiers:

            raise ValueError(
                "Duplicate alert in detection result."
            )

        identifiers.add(expected_id)

    # Reject non-JSON data before opening a transaction.

    try:

        return canonical_json(result)

    except (TypeError, ValueError) as error:

        raise ValueError(
            "Detection result is not valid JSON data."
        ) from error


# 2. Store a complete detection run atomically

def save_detection_run(result):

    payload = validate_detection_result(
        result
    )

    run_id = hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()

    created = 0

    updated = 0

    with closing(get_connection()) as connection, connection:

        connection.execute("BEGIN IMMEDIATE")

        recorded_at = utc_now()

        cursor = connection.execute(
            """
            INSERT INTO detection_runs (

                run_id,
                recorded_at,
                window_start,
                window_end,
                analyzed_packets,
                total_alerts,
                result_json

            )

            VALUES (?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT(run_id) DO NOTHING
            """,

            (
                run_id,

                recorded_at,

                result["window_start"],

                result["window_end"],

                result["summary"]["analyzed_packets"],

                result["summary"]["total_alerts"],

                payload
            )
        )

        inserted = cursor.rowcount == 1

        if inserted:

            for alert in result["alerts"]:

                exists = connection.execute(
                    "SELECT 1 FROM alerts WHERE alert_id = ?",

                    (alert["alert_id"],)
                ).fetchone()

                values = {

                    **alert,

                    "evidence_json": canonical_json(
                        alert["evidence"]
                    ),

                    "recorded_at": recorded_at,

                    "run_id": run_id
                }

                connection.execute(
                    """
                    INSERT INTO alerts (

                        alert_id,
                        rule_id,
                        host,
                        subject,
                        host_scope,

                        severity,
                        title,
                        description,
                        evidence_json,

                        window_start,
                        window_end,

                        first_recorded_at,
                        last_recorded_at,

                        first_run_id,
                        last_run_id,

                        status_updated_at

                    )

                    VALUES (

                        :alert_id,
                        :rule_id,
                        :host,
                        :subject,
                        :host_scope,

                        :severity,
                        :title,
                        :description,
                        :evidence_json,

                        :window_start,
                        :window_end,

                        :recorded_at,
                        :recorded_at,

                        :run_id,
                        :run_id,

                        :recorded_at

                    )

                    ON CONFLICT(alert_id) DO UPDATE SET

                        host_scope = excluded.host_scope,

                        severity = excluded.severity,

                        title = excluded.title,

                        description = excluded.description,

                        evidence_json = excluded.evidence_json,

                        last_recorded_at = excluded.last_recorded_at,

                        last_run_id = excluded.last_run_id,

                        observation_count =
                            alerts.observation_count + 1
                    """,

                    values
                )

                if exists is None:

                    created += 1

                else:

                    updated += 1

    return {

        "run_id": run_id,

        "run_inserted": inserted,

        "created_alerts": created,

        "updated_alerts": updated,

        "detected_alerts": result["summary"]["total_alerts"]
    }


# 3. Read stored alerts and run history

def validate_limit(limit):

    if (
        type(limit) is not int
        or not 1 <= limit <= 1000
    ):

        raise ValueError(
            "Limit must be an integer from 1 to 1000."
        )


def decode_alert(row):

    alert = dict(row)

    alert["evidence"] = json.loads(
        alert.pop("evidence_json")
    )

    return alert


def get_alert(alert_id):

    with closing(get_connection()) as connection:

        row = connection.execute(
            "SELECT * FROM alerts WHERE alert_id = ?",

            (alert_id,)
        ).fetchone()

        return (
            decode_alert(row)
            if row is not None
            else None
        )


def get_recent_alerts(
    limit=100,
    status=None,
    severity=None
):

    validate_limit(limit)

    if status is not None and status not in STATUSES:

        raise ValueError(
            "Invalid alert status."
        )

    if severity is not None and severity not in SEVERITIES:

        raise ValueError(
            "Invalid alert severity."
        )

    query = "SELECT * FROM alerts WHERE 1 = 1"

    parameters = []

    if status is not None:

        query += " AND status = ?"

        parameters.append(status)

    if severity is not None:

        query += " AND severity = ?"

        parameters.append(severity)

    query += (
        " ORDER BY last_recorded_at DESC,"
        " alert_id ASC LIMIT ?"
    )

    parameters.append(limit)

    with closing(get_connection()) as connection:

        return [
            decode_alert(row)

            for row in connection.execute(
                query,
                parameters
            )
        ]


def get_recent_detection_runs(limit=100):

    validate_limit(limit)

    with closing(get_connection()) as connection:

        rows = connection.execute(
            """
            SELECT

                run_id,
                recorded_at,
                window_start,
                window_end,
                analyzed_packets,
                total_alerts

            FROM detection_runs

            ORDER BY recorded_at DESC, run_id ASC

            LIMIT ?
            """,

            (limit,)
        )

        return [
            dict(row)
            for row in rows
        ]


def get_detection_run(run_id):

    with closing(get_connection()) as connection:

        row = connection.execute(
            "SELECT * FROM detection_runs WHERE run_id = ?",

            (run_id,)
        ).fetchone()

        if row is None:

            return None

        record = dict(row)

        record["result"] = json.loads(
            record.pop("result_json")
        )

        return record


# 4. Alert triage and summary

def update_alert_status(
    alert_id,
    status
):

    if status not in STATUSES:

        raise ValueError(
            "Invalid alert status."
        )

    with closing(get_connection()) as connection, connection:

        cursor = connection.execute(
            """
            UPDATE alerts

            SET status = ?,
                status_updated_at = ?

            WHERE alert_id = ?
            AND status != ?
            """,

            (
                status,
                utc_now(),
                alert_id,
                status
            )
        )

        return cursor.rowcount == 1


def get_alert_summary():

    summary = {

        "total_alerts": 0,

        "status_counts": {
            status: 0
            for status in STATUSES
        },

        "severity_counts": {
            severity: 0
            for severity in SEVERITIES
        }
    }

    with closing(get_connection()) as connection:

        rows = connection.execute(
            """
            SELECT

                status,
                severity,
                COUNT(*) AS total

            FROM alerts

            GROUP BY status, severity
            """
        )

        for row in rows:

            count = row["total"]

            summary["total_alerts"] += count

            summary["status_counts"][
                row["status"]
            ] += count

            summary["severity_counts"][
                row["severity"]
            ] += count

    return summary