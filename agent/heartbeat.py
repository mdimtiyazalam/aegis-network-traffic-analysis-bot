"""Local Linux worker status, separate from packet and detection records."""
import fcntl
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import time


def location():
    from config import settings
    return Path(settings.PROJECT_ROOT) / "logs" / "bot-health.json"


class Heartbeat:
    """Publish progress on each phase change. A stalled phase cannot renew itself."""

    def __init__(self, path=None):
        self.path = Path(path) if path else location()
        self.completed = self.failures = 0
        self.last_packets = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = self.path.with_suffix(".lock").open("a")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.started = time()
            self.phase("starting", 60)
        except BaseException:
            self.lock.close()
            raise
        return self

    def phase(self, name, seconds):
        now = time()
        record = dict(pid=os.getpid(), started=self.started, updated=now,
                      deadline=now + seconds, phase=name, completed=self.completed,
                      failures=self.failures, last_packets=self.last_packets)
        temp = None
        try:
            with NamedTemporaryFile("w", dir=self.path.parent, delete=False) as stream:
                temp = Path(stream.name)
                json.dump(record, stream, allow_nan=False)
            os.replace(temp, self.path)
        finally:
            if temp:
                temp.unlink(missing_ok=True)

    def __exit__(self, kind, value, traceback):
        try:
            self.phase("stopped" if kind in (None, KeyboardInterrupt) else "failed", 0)
        finally:
            self.lock.close()


def health(path=None, now=None):
    """Read without creating files. Report lost workers and missed deadlines."""
    try:
        p = Path(path) if path else location()
        current = time() if now is None else now
        data = json.loads(p.read_text())
        phase = data["phase"]
        if phase not in ("starting", "capturing", "analysing", "waiting",
                         "retrying", "stopped", "failed"):
            raise ValueError
        age = current - data["updated"]
        if age < 0 or not all(type(data[k]) is int and data[k] >= 0
                              for k in ("pid", "completed", "failures")):
            raise ValueError
        if phase in ("stopped", "failed"):
            state = phase
        elif current >= data["deadline"]:
            state = "unresponsive"
        else:
            with p.with_suffix(".lock").open("r") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    state = "degraded" if data["failures"] else "running"
                else:
                    state = "unresponsive"
        return dict(state=state, phase=phase, age_seconds=int(age),
                    pid=data["pid"], completed=data["completed"],
                    failures=data["failures"], last_packets=data["last_packets"])
    except (OSError, ValueError, TypeError, KeyError, OverflowError, AttributeError):
        return {"state": "unknown"}


if __name__ == "__main__":
    print(json.dumps(health(), indent=2))
