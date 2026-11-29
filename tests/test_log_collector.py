import json
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

import common
from collect import log_collector as lc

CFG = {"evidence": {
    "defender_log": "Microsoft-Windows-Windows Defender/Operational",
    "sysmon_log": "Microsoft-Windows-Sysmon/Operational",
}}
START = "2026-01-01T00:00:00+00:00"
END = "2026-01-01T00:10:00+00:00"


def fake(stdout="", exc=None):
    def _f(script, timeout=120):
        if exc:
            raise exc
        return SimpleNamespace(stdout=stdout, stderr="", returncode=0)
    return _f


class RealMachine(unittest.TestCase):
    def test_defender_real_returns_list(self):
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=10)
        r = lc.collect_defender_events(start.isoformat(), end.isoformat(), CFG)
        self.assertIsInstance(r, list)

    def test_sysmon_absent_returns_empty(self):
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=10)
        self.assertEqual(lc.collect_sysmon_events(start.isoformat(), end.isoformat(), CFG), [])


class Mocked(unittest.TestCase):
    def run_with(self, stdout="", exc=None, fn=lc.collect_defender_events):
        with mock.patch.object(common, "run_powershell", fake(stdout, exc)):
            return fn(START, END, CFG)

    def test_single_object(self):
        out = json.dumps({"Id": 1116, "TimeCreated": "2026-01-01T00:05:00.0000000Z", "Message": "Threat: Ünïcödé"})
        r = self.run_with(out)
        self.assertEqual(len(r), 1)
        e = r[0]
        self.assertEqual((e.source, e.event_id), ("defender", 1116))
        self.assertEqual(e.time_created, "2026-01-01T00:05:00.0000000Z")
        self.assertIn("Ünïcödé", e.message)
        self.assertEqual(e.raw["Id"], 1116)

    def test_array(self):
        out = json.dumps([{"Id": i, "TimeCreated": "t", "Message": "m"} for i in (1, 2, 3)])
        r = self.run_with(out, fn=lc.collect_sysmon_events)
        self.assertEqual([e.event_id for e in r], [1, 2, 3])
        self.assertTrue(all(e.source == "sysmon" for e in r))

    def test_edge_cases(self):
        self.assertEqual(self.run_with(""), [])
        self.assertEqual(self.run_with("[]"), [])
        self.assertEqual(self.run_with("not json"), [])
        self.assertEqual(self.run_with(exc=subprocess.TimeoutExpired("powershell", 60)), [])

    def test_collect_all_merges(self):
        out = json.dumps([{"Id": 5, "TimeCreated": "t", "Message": "m"}])
        with mock.patch.object(common, "run_powershell", fake(out)):
            r = lc.collect_all(START, END, CFG)
        self.assertEqual(sorted(e.source for e in r), ["defender", "sysmon"])


class NativeChannels(unittest.TestCase):
    """The widened telemetry set: EventData capture and the native Windows channels."""

    FULL_CFG = {"evidence": {
        "defender_log": "Microsoft-Windows-Windows Defender/Operational",
        "sysmon_log": "Microsoft-Windows-Sysmon/Operational",
        "security_log": "Security",
        "security_event_ids": {4688: "Process creation", 4697: "Service installed"},
        "system_log": "System",
        "system_event_ids": [7045],
        "powershell_log": "Microsoft-Windows-PowerShell/Operational",
        "powershell_event_ids": [4104],
    }}

    def test_event_data_is_parsed_into_data(self):
        out = json.dumps([{"Id": 7045, "TimeCreated": "t", "Message": "m",
                           "Data": {"ServiceName": "Svc", "ImagePath": "x.exe"}}])
        with mock.patch.object(common, "run_powershell", fake(out)):
            r = lc.collect_system_events(START, END, self.FULL_CFG)
        self.assertEqual(r[0].data, {"ServiceName": "Svc", "ImagePath": "x.exe"})
        self.assertEqual(r[0].source, "system")

    def test_missing_or_bad_data_yields_empty_dict(self):
        for payload in ({"Id": 1, "TimeCreated": "t", "Message": "m"},
                        {"Id": 1, "TimeCreated": "t", "Message": "m", "Data": "oops"}):
            with mock.patch.object(common, "run_powershell", fake(json.dumps([payload]))):
                r = lc.collect_defender_events(START, END, CFG)
            self.assertEqual(r[0].data, {})

    def test_data_values_are_stringified(self):
        out = json.dumps([{"Id": 4104, "TimeCreated": "t", "Message": "m",
                           "Data": {"MessageNumber": 1, "Path": None}}])
        with mock.patch.object(common, "run_powershell", fake(out)):
            r = lc.collect_powershell_events(START, END, self.FULL_CFG)
        self.assertEqual(r[0].data, {"MessageNumber": "1", "Path": ""})

    def test_channels_absent_from_config_are_skipped(self):
        out = json.dumps([{"Id": 1, "TimeCreated": "t", "Message": "m"}])
        with mock.patch.object(common, "run_powershell", fake(out)):
            for fn in (lc.collect_security_events, lc.collect_system_events,
                       lc.collect_powershell_events):
                self.assertEqual(fn(START, END, CFG), [])   # CFG has no native channels

    def test_collect_all_merges_every_configured_channel(self):
        out = json.dumps([{"Id": 1, "TimeCreated": "t", "Message": "m"}])
        with mock.patch.object(common, "run_powershell", fake(out)):
            r = lc.collect_all(START, END, self.FULL_CFG)
        self.assertEqual(sorted(e.source for e in r),
                         ["defender", "powershell", "security", "sysmon", "system"])

    def test_event_id_filter_reaches_the_script(self):
        s = lc._build_script("Security", START, END, [4688, 4697])
        self.assertIn("$flt['Id']=@(4688,4697)", s)
        self.assertIn("-MaxEvents", s)
        self.assertNotIn("Id'][=]", s)

    def test_no_id_filter_when_none(self):
        self.assertNotIn("$flt['Id']", lc._build_script("System", START, END, None))

    def test_ids_from_dict_or_list(self):
        cfg = {"evidence": {"security_event_ids": {4688: "a"}, "system_event_ids": [7045]}}
        self.assertEqual(lc._ids(cfg, "security_event_ids"), [4688])
        self.assertEqual(lc._ids(cfg, "system_event_ids"), [7045])
        self.assertIsNone(lc._ids(cfg, "missing_key"))
        self.assertIsNone(lc._ids({"evidence": {"x": ["bad"]}}, "x"))

    def test_security_unreadable_is_not_an_error(self):
        """Without administrator the Security channel cannot be read; that must yield [], not raise."""
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=5)
        r = lc.collect_security_events(start.isoformat(), end.isoformat(), self.FULL_CFG)
        self.assertIsInstance(r, list)


if __name__ == "__main__":
    unittest.main()
