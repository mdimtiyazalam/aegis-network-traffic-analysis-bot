import unittest
from datetime import date, datetime, timezone, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from aegis_alert_lab import sandbox, sample, repo
from analysis import aegis_daily as daily


class DailyTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory())) / "daily"
        self.now = datetime(2026,12,24,18,35,tzinfo=timezone.utc)

    def test_cutoff(self):
        self.assertEqual(daily.due(self.now), date(2026,12,24))
        self.assertEqual(daily.due(self.now-timedelta(seconds=1)), date(2026,12,23))

    def test_year_boundary(self):
        self.assertEqual(daily.due(datetime(2027,1,1,0,5,tzinfo=daily.IST)),date(2026,12,31))

    def test_bounds(self):
        with patch.object(daily,"history") as h, patch.object(daily,"render",return_value="page"):
            daily.document(date(2026,12,24))
            h.assert_called_once_with(minutes=1440,end="2026-12-24T18:30:00+00:00",include_alerts=True)

    def test_actual_report(self):
        with sandbox() as path:
            repo.save_detection_run(sample(path))
            now = datetime.now(daily.IST)
            target = daily.document(now.date())
            self.assertIn("All hosts",target)
            self.assertIn("Synthetic demo",target)
            self.assertIn(now.date().isoformat()+" IST",target)

    @patch.object(daily,"document",return_value="first")
    def test_repeat_private(self, generate):
        file, = daily.run(self.folder,self.now)
        self.assertEqual(file.name,"AEGIS-2026-12-24-IST.html")
        self.assertEqual(file.stat().st_mode & 0o777,0o600)
        self.assertFalse(daily.publish(file,"replacement"))
        self.assertEqual(daily.run(self.folder,self.now),[])
        self.assertEqual(file.read_text(),"first")
        generate.assert_called_once()

    @patch.object(daily,"document",return_value="page")
    def test_catch_up(self, generate):
        daily.run(self.folder,self.now)
        files = daily.run(self.folder,self.now+3*daily.DAY)
        self.assertEqual([p.name for p in files],[f"AEGIS-2026-12-{d}-IST.html" for d in (25,26,27)])

    def test_retry(self):
        with patch.object(daily,"document",side_effect=RuntimeError), self.assertRaises(RuntimeError):
            daily.run(self.folder,self.now)
        self.assertFalse(list(self.folder.glob("*.html")))
        with patch.object(daily,"document",return_value="page"):
            self.assertEqual(len(daily.run(self.folder,self.now+daily.DAY)),2)

    def test_reject_symlink(self):
        self.folder.symlink_to(self.folder.parent)
        with self.assertRaises(PermissionError):
            daily.run(self.folder,self.now)
