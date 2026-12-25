"""Persistent capture for the Linux monitor. Bounded CLI remains available."""
from collections import Counter
from datetime import datetime, timedelta
import os
import signal
import subprocess
from threading import Event, Thread, Lock
from time import monotonic

from scapy.all import PcapReader
from agent import network_bot as bot
from agent.heartbeat import Heartbeat
from capture.dumpcap_manager import build_dumpcap_command
from capture.packet_capture import should_capture_packet, process_packet, store_packet
from config import settings

LOG = bot.LOGGER
GRACE = 2.0


def command():
    # Keep the existing interface, SSH exclusion, PCAP format and pipe.
    cmd = build_dumpcap_command()
    i = cmd.index("-a")
    if not cmd[i + 1].startswith("duration:"):
        raise ValueError("Unexpected dumpcap stop condition")
    del cmd[i:i + 2]
    return cmd


class Windows:
    """Only counters cross threads. A packet belongs to [start, end)."""
    def __init__(self, start, seconds):
        self.origin = self.start = start
        self.width = timedelta(seconds=seconds)
        self.counts = Counter()
        self.lock = Lock()
        self.index = 0

    @property
    def end(self):
        return self.start + self.width

    def accept(self, packet):
        if not should_capture_packet(packet):
            return
        row = process_packet(packet)
        stamp = datetime.fromisoformat(row["timestamp"])
        bucket = (stamp - self.origin) // self.width
        # Commit before advertising a row to the analyser.
        with self.lock:
            store_packet(row)
            if bucket < self.index:
                LOG.warning("Late packet stored outside open analysis windows: %s", stamp)
            else:
                self.counts[bucket] += 1

    def finish(self, worker, pid, until=None):
        with self.lock:
            start = self.start
            end = self.end if until is None else min(until, self.end)
            if end <= start:
                return
            count = self.counts.pop(self.index, 0)
            self.start = end
            self.index += 1
        worker.phase("analysing", 90)
        bot.run_analysis_cycle(start, end, {
            "backend": "persistent", "pid": pid, "packets_stored": count,
            "storage_failures": 0, "partial": end - start < self.width,
        })
        worker.completed += 1
        worker.last_packets = count
        worker.phase("capturing", self.width.total_seconds() + GRACE + 20)


def monitor(worker, stop, seconds, grace=GRACE):
    args = command()
    ready, done = Event(), Event()
    errors = []
    windows = Windows(bot.utc_now(), seconds)
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=None, shell=False, start_new_session=True)

    def read():
        try:
            with PcapReader(proc.stdout) as packets:
                ready.set()
                for packet in packets:
                    windows.accept(packet)
        except Exception as exc:
            errors.append(exc)
        finally:
            done.set()

    reader = Thread(target=read, name="aegis-pcap", daemon=True)
    try:
        reader.start()
        deadline = monotonic() + 15
        while not ready.wait(0.1):
            if done.is_set() or monotonic() >= deadline:
                raise RuntimeError("No PCAP header from dumpcap") from (errors or [None])[0]
            if stop.is_set():
                return
        LOG.info("Persistent capture ready. Dumpcap process ID: %d", proc.pid)
        worker.phase("capturing", seconds + grace + 20)
        tick = monotonic()
        while not stop.is_set():
            if done.is_set() or proc.poll() is not None:
                raise RuntimeError("Capture ended unexpectedly") from (errors or [None])[0]
            now = bot.utc_now()
            if abs((now - windows.origin).total_seconds() - (monotonic() - tick)) > 20:
                raise RuntimeError("Clock changed during capture. Restarting time windows.")
            remaining = (windows.end - now).total_seconds() + grace
            if remaining <= 0:
                windows.finish(worker, proc.pid)
            else:
                stop.wait(min(remaining, 0.2))
    finally:
        # SIGTERM asks dumpcap to flush its pipe. The reader stays alive to drain it.
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=settings.DUMPCAP_SHUTDOWN_TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            LOG.error("Forced dumpcap shutdown. Capture tail may be incomplete.")
        stopped = bot.utc_now()
        if reader.ident is not None:
            reader.join(timeout=10)
        if reader.is_alive():
            raise RuntimeError("Capture reader failed to drain")
        proc.stdout.close()
    if proc.returncode not in (0, -signal.SIGTERM):
        raise RuntimeError(f"Capture exited with code {proc.returncode}")
    if errors:
        raise RuntimeError("Failed to drain capture") from errors[0]
    if stopped - windows.start > timedelta(seconds=seconds + grace + 60):
        raise RuntimeError("Shutdown backlog too large. Inspect stored packets.")
    while windows.start < stopped:
        windows.finish(worker, proc.pid, stopped)


def main():
    stop = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    handlers = bot.configure_logging()
    try:
        if os.geteuid() == 0:
            raise PermissionError("Run the monitor as a non-root user")
        bot.validate_live_settings()
        with Heartbeat() as worker:
            bot.db_manager.initialize_database()
            monitor(worker, stop, settings.CAPTURE_TIMEOUT)
        return 0
    except Exception:
        LOG.exception("Stream failed. Check the service journal before retrying.")
        return 1
    finally:
        bot.close_logging(handlers)


if __name__ == "__main__":
    raise SystemExit(main())
