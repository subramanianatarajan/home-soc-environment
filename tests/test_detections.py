import configparser
import sys
import unittest
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import detect

APP = ROOT / "splunk" / "home_soc_detections" / "default"


class RuleTests(unittest.TestCase):
    """The sample holds one attack plus normal activity that must not alert."""

    @classmethod
    def setUpClass(cls):
        cls.events = detect.load(ROOT / "sample_data" / "windows_security.csv")

    def test_brute_force(self):
        self.assertEqual(detect.brute_force(self.events), {("10.10.10.66", "svc_backup")})

    def test_lateral_movement(self):
        self.assertEqual(detect.lateral_movement(self.events), {("svc_backup", "10.10.10.66")})

    def test_privileged_group(self):
        self.assertEqual({g for _, g in detect.privileged_group_change(self.events)}, {"Domain Admins"})

    def test_seven_failures_do_not_alert(self):
        failures = [e for e in self.events if e["EventCode"] == "4625" and e["IpAddress"] == "10.10.10.66"]
        others = [e for e in self.events if e not in failures]
        events = sorted(others + failures[-7:], key=lambda e: e["time"])
        self.assertEqual(detect.brute_force(events), set())


class SplunkConfigTests(unittest.TestCase):
    """Catch drift between the Splunk searches and the tested Python rules."""

    @classmethod
    def setUpClass(cls):
        conf = configparser.RawConfigParser(strict=True, delimiters=("=",))
        text = (APP / "savedsearches.conf").read_text().replace("\\\n", " ")
        conf.read_string(text)
        cls.search = {name: conf[name]["search"] for name in conf.sections()}

    def test_same_rules(self):
        self.assertEqual({n.replace("HomeSOC - ", "") for n in self.search}, set(detect.RULES))

    def test_same_thresholds(self):
        minutes = lambda w: int(w / timedelta(minutes=1))
        brute = self.search["HomeSOC - Brute force followed by success"]
        lateral = self.search["HomeSOC - Lateral movement across hosts"]
        self.assertIn(f"failures>={detect.FAILED_LOGONS} ", brute)
        self.assertIn(f"time_window={minutes(detect.BRUTE_FORCE_WINDOW)}m", brute)
        self.assertIn(f"host_count>={detect.HOST_COUNT} ", lateral)
        self.assertIn(f"time_window={minutes(detect.LATERAL_WINDOW)}m", lateral)
        self.assertIn(detect.PRIVILEGED_SID.pattern, self.search["HomeSOC - Member added to privileged group"])


if __name__ == "__main__":
    unittest.main()
