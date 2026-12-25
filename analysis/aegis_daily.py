"""Generate one private all-host report per completed Indian calendar day."""
import os
import stat
import tempfile
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from analysis.aegis_report import history, render

IST = ZoneInfo("Asia/Kolkata")
DAY = timedelta(days=1)


def due(now):
    if now.tzinfo is None:
        raise ValueError("Use a timezone-aware clock")
    return (now.astimezone(IST) - timedelta(minutes=5)).date() - DAY


def document(day):
    end = datetime.combine(day + DAY, time.min, IST).astimezone(timezone.utc)
    data = history(minutes=1440, end=end.isoformat(), include_alerts=True)
    label = f"Daily report · {day.isoformat()} IST · All hosts · Table times in UTC"
    return render(data).replace("</header>", f"</header><p><b>{label}</b></p>", 1)


def existing(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
        raise ValueError(f"Inspect invalid report or tracking file: {path}")
    return True


def publish(path, body):
    # A hard link publishes the complete file without replacing an existing one.
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(body)
            output.flush()
            os.fsync(output.fileno())
        try:
            os.link(tmp, path)
        except FileExistsError:
            if not existing(path):
                raise
            return False
        return True
    finally:
        os.unlink(tmp)


def run(folder, now):
    last = due(now)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    if folder.is_symlink() or folder.stat().st_mode & 0o077:
        raise PermissionError(f"Expected a private directory with mode 0700: {folder}")
    marker = folder / ".first-day"
    if not existing(marker):
        publish(marker, last.isoformat())
    day = date.fromisoformat(marker.read_text(encoding="utf-8").strip())
    created = []
    while day <= last:
        target = folder / f"AEGIS-{day}-IST.html"
        if not existing(target) and publish(target, document(day)):
            created.append(target)
        day += DAY
    return created


if __name__ == "__main__":
    files = run(Path("reports/daily"), datetime.now(timezone.utc))
    for path in files:
        print(path)
    print(f"Daily reports created: {len(files)}")
