"""Explain a dashboard snapshot without accessing the database or the network."""
from datetime import datetime, timezone, timedelta

# Adjust for deployments that intentionally capture less often.
MAX_AGE = timedelta(minutes=15)


def _age(value, now):
    if not value:
        return None
    try:
        timestamp = datetime.fromisoformat(value)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        delta = now - timestamp
        return delta if delta >= timedelta(0) else None
    except (ValueError, TypeError, OverflowError):
        return None


def _label(delta):
    if delta is None:
        return "time unavailable"
    minutes = int(delta.total_seconds() // 60)
    if minutes < 1:
        return "under a minute ago"
    if minutes < 60:
        return f"{minutes} min ago"
    return f"{minutes // 60} h {minutes % 60} min ago"


def summarize(snapshot, now=None, max_age=MAX_AGE):
    """Compare UTC packet, run and coverage times. No writes or external calls."""
    if now is None:
        now = datetime.now(timezone.utc)
    if now.tzinfo is None or max_age <= timedelta(0):
        raise ValueError("Use an aware clock and a positive age limit.")
    run = snapshot.get("latest_run") or {}
    packet = _age(snapshot["totals"].get("last_packet_at"), now)
    recorded = _age(run.get("recorded_at"), now)
    end = _age(run.get("window_end"), now)
    ages = (packet, recorded, end)
    reasons = []
    if any(a is not None and a >= max_age for a in ages):
        state = "stale"
        title = "Monitoring data is outdated"
    elif any(a is None for a in ages):
        state = "unknown"
        title = "Monitoring freshness unverified"
    elif not run.get("analyzed_packets"):
        state = "empty"
        title = "Latest run analysed no packets"
    else:
        state = "recent"
        title = "Recent monitoring data"

    reasons.append(f"Last packet: {_label(packet)}. Last run: {_label(recorded)}.")
    if run and (end is None or end >= max_age):
        reasons.append(f"Analysis window ended: {_label(end)}.")
    if state != "recent":
        reasons.append("Current activity is unconfirmed. Check capture and detection logs.")
    elif packet < end:
        reasons.append("Newer packets arrived after the last analysis window.")

    protocols = snapshot.get("protocol_distribution", [])
    total = snapshot["totals"]["total_packets"]
    if total and protocols:
        top = max(protocols, key=lambda p: p["packet_count"])
        share = 100 * top["packet_count"] / total
        reasons.append(f'{top["protocol"]} accounts for {share:.1f}% of stored packets.')

    new = snapshot["status_counts"]["New"]
    high = snapshot["new_high"]
    if high:
        reasons.append("Review new high-severity alerts first.")
    elif new:
        reasons.append("Review the new alerts and their supporting evidence.")
    return {"state": state, "title": title, "message": " ".join(reasons)}


if __name__ == "__main__":
    from dashboard.server import get_overview

    result = summarize(get_overview())
    print(result["title"])
    print(result["message"])
