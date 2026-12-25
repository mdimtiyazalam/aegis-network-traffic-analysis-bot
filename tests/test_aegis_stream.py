"""Offline stream checks. Never launch a real network capture."""
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Timer
from unittest.mock import Mock, patch
from scapy.all import Ether, IP, ICMP, TCP
from agent import aegis_stream as stream
from database import db_manager as db

# Write a little-endian PCAP to stdout using the same pipe as dumpcap.
SOURCE = """
import struct,sys,time
out=sys.stdout.buffer
out.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
out.flush()
for i in range(10):
    for raw in sys.argv[1:]:
        frame=bytes.fromhex(raw)
        sec,ns=divmod(time.time_ns(),10**9)
        out.write(struct.pack('<IIII',sec,ns//1000,len(frame),len(frame))+frame)
    out.flush()
    time.sleep(.1)
time.sleep(20)
"""


def echo(reply=False):
    a,b = '192.168.195.20','192.168.195.130'
    if reply:
        a,b = b,a
    return Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src=a,dst=b)/ICMP(type=0 if reply else 8)


class StreamTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.enterContext(patch.multiple(db, DATABASE_DIRECTORY=root, DATABASE_PATH=root/'test.db'))
        db.initialize_database()
        self.worker = Mock(completed=0)
        self.windows = stream.Windows(datetime.fromtimestamp(1700000000, timezone.utc),30)

    def test_command_retains_capture_filter(self):
        cmd = ['dumpcap','-i','ens37','-p','-a','duration:30','-f','filter','-P','-q','-w','-']
        with patch.object(stream,'build_dumpcap_command',return_value=cmd.copy()):
            self.assertEqual(stream.command(),cmd[:4]+cmd[6:])

    def test_boundary_and_idle(self):
        for stamp in (1700000029.999999,1700000030):
            pkt = echo()
            pkt.time = stamp
            self.windows.accept(pkt)
        for count in (1,1,0):
            self.windows.finish(self.worker,1)
            self.assertEqual(self.worker.last_packets,count)

    def test_late_packet_stored_with_warning(self):
        self.windows.finish(self.worker,1)
        pkt = echo()
        pkt.time = 1700000001
        with self.assertLogs(stream.LOG,level='WARNING'):
            self.windows.accept(pkt)
        self.assertFalse(self.windows.counts)
        with closing(db.get_connection()) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM packets").fetchone()[0],1)

    def test_filter(self):
        pkt = IP(src='192.168.195.1',dst='192.168.195.130')/TCP(dport=22)
        with patch.object(stream,'should_capture_packet',return_value=False), patch.object(stream,'store_packet') as store:
            self.windows.accept(pkt)
            store.assert_not_called()

    def test_storage_error(self):
        with patch.object(stream,'store_packet',side_effect=OSError), self.assertRaises(OSError):
            self.windows.accept(echo())
        self.assertFalse(self.windows.counts)

    def test_missing_header(self):
        with patch.object(stream,'command',return_value=[sys.executable,'-c','pass']):
            with self.assertRaisesRegex(RuntimeError,'header'):
                stream.monitor(self.worker, Event(),30)

    def test_unexpected_eof(self):
        cmd = [sys.executable,'-u','-c',SOURCE.split('for i in range')[0]]
        with patch.object(stream,'command',return_value=cmd):
            with self.assertRaisesRegex(RuntimeError,'unexpectedly'):
                stream.monitor(self.worker,Event(),30)

    def test_one_process_across_windows(self):
        cmd = [sys.executable,'-u','-c',SOURCE,bytes(echo()).hex(),bytes(echo(True)).hex()]
        stop = Event()
        timer = Timer(1.65,stop.set)
        timer.start()
        self.addCleanup(timer.cancel)
        with patch.object(stream,'command',return_value=cmd), patch.object(
                stream.bot,'run_analysis_cycle',wraps=stream.bot.run_analysis_cycle) as runs:
            stream.monitor(self.worker,stop,.5,.2)
        calls = [c.args for c in runs.call_args_list]
        self.assertGreaterEqual(len(calls),3)
        self.assertEqual(len({c[2]['pid'] for c in calls}),1)
        self.assertEqual(sum(c[2]['packets_stored'] for c in calls),20)
        for prev,cur in zip(calls,calls[1:]):
            self.assertEqual(prev[1],cur[0])
        with closing(db.get_connection()) as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM packets').fetchone()[0],20)
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM detection_runs').fetchone()[0],len(calls))
