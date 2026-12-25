import unittest
from aegis_alert_lab import sandbox
from aegis_spike_lab import seed
from analysis.aegis_history import history
from analysis.aegis_report import render


class VisualReportTests(unittest.TestCase):
    def setUp(self):
        self.path=self.enterContext(sandbox())

    def test_empty(self):
        page=render(history(include_alerts=True))
        self.assertIn("No matching packets",page)
        self.assertEqual(page.count('class="slot absent"'),24)

    def test_sizes(self):
        for minutes,n in [(15,15),(60,12),(360,12),(1440,24),(10080,28)]:
            page=render(history(minutes=minutes,include_alerts=True))
            self.assertEqual(page.count('class="slot '),n)

    def test_spike(self):
        seed(self.path)
        page=render(history(minutes=10080,include_alerts=True))
        for value in ("Unusual host packet count","Synthetic demo","UDP","100.0%","400","class=\"slot recorded\""):
            self.assertIn(value,page)

    def test_escape(self):
        seed(self.path)
        d=history(minutes=10080,include_alerts=True)
        d["protocols"]={"<script>":400}
        page=render(d)
        self.assertNotIn("<script>",page)
        self.assertIn("&lt;script&gt;",page)
