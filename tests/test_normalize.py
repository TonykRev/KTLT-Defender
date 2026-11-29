"""
Unit tests for collect/normalize.py — the native-telemetry -> Sigma taxonomy mapper.

This is the layer that lets the supplementary Sigma rules run without Sysmon, so each supported
channel gets an explicit test: the right category, the right field names, and no invented values.
"""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collect import normalize as nrm


def ev(source, event_id, **data):
    return SimpleNamespace(source=source, event_id=event_id, data=dict(data),
                           time_created="2026-11-29T10:00:00Z", message="", raw={})


class ProcessCreation(unittest.TestCase):
    def test_security_4688_maps_to_sysmon_field_names(self):
        n = nrm.normalize(ev("security", 4688,
                             NewProcessName=r"C:\Windows\System32\cmd.exe",
                             ParentProcessName=r"C:\Windows\explorer.exe",
                             CommandLine="cmd /c whoami",
                             SubjectUserName="student"))
        self.assertEqual(n["_category"], "process_creation")
        self.assertEqual(n["Image"], r"C:\Windows\System32\cmd.exe")
        self.assertEqual(n["ParentImage"], r"C:\Windows\explorer.exe")
        self.assertEqual(n["CommandLine"], "cmd /c whoami")
        self.assertEqual(n["User"], "student")
        self.assertEqual(n["_tier"], 1)

    def test_sysmon_1_keeps_native_names(self):
        n = nrm.normalize(ev("sysmon", 1, Image="a.exe", CommandLine="a", ParentImage="b.exe"))
        self.assertEqual(n["_category"], "process_creation")
        self.assertEqual((n["Image"], n["ParentImage"]), ("a.exe", "b.exe"))
        self.assertEqual(n["_tier"], 2)

    def test_missing_command_line_is_absent_not_empty(self):
        # 4688 carries no CommandLine unless cmdline auditing is on; the field must not be faked.
        n = nrm.normalize(ev("security", 4688, NewProcessName="a.exe", CommandLine=""))
        self.assertNotIn("CommandLine", n)


class RegistryAndHandles(unittest.TestCase):
    def test_4657_joins_key_and_value_name(self):
        n = nrm.normalize(ev("security", 4657,
                             ObjectName=r"\REGISTRY\USER\S-1-5-21\Software\Microsoft\Windows\CurrentVersion\Run",
                             ObjectValueName="Updater",
                             NewValue=r"C:\Users\Public\x.exe"))
        self.assertEqual(n["_category"], "registry_set")
        self.assertTrue(n["TargetObject"].endswith(r"\Run\Updater"))
        self.assertEqual(n["Details"], r"C:\Users\Public\x.exe")

    def test_4657_without_value_name_keeps_key(self):
        n = nrm.normalize(ev("security", 4657, ObjectName=r"HKLM\Software\X", NewValue="1"))
        self.assertEqual(n["TargetObject"], r"HKLM\Software\X")

    def test_4656_maps_to_process_access(self):
        n = nrm.normalize(ev("security", 4656,
                             ObjectName=r"\Device\HarddiskVolume3\Windows\System32\lsass.exe",
                             AccessMask="0x1410",
                             ProcessName=r"C:\Windows\System32\rundll32.exe"))
        self.assertEqual(n["_category"], "process_access")
        self.assertTrue(n["TargetImage"].endswith(r"\lsass.exe"))
        self.assertEqual(n["GrantedAccess"], "0x1410")
        self.assertEqual(n["SourceImage"], r"C:\Windows\System32\rundll32.exe")


class ServicesTasksScripts(unittest.TestCase):
    def test_system_7045_is_tier_zero(self):
        n = nrm.normalize(ev("system", 7045, ServiceName="Svc", ImagePath="%COMSPEC% /c x",
                             ServiceType="user mode service", StartType="auto start",
                             AccountName="LocalSystem"))
        self.assertEqual(n["_category"], "service_install")
        self.assertEqual(n["ImagePath"], "%COMSPEC% /c x")
        self.assertEqual(n["_tier"], 0)

    def test_security_4697_uses_its_own_field_names(self):
        n = nrm.normalize(ev("security", 4697, ServiceName="Svc", ServiceFileName="x.exe",
                             ServiceStartType="2", ServiceAccount="LocalSystem"))
        self.assertEqual(n["_category"], "service_install")
        self.assertEqual(n["ImagePath"], "x.exe")
        self.assertEqual(n["StartType"], "2")

    def test_4698_scheduled_task(self):
        n = nrm.normalize(ev("security", 4698, TaskName=r"\Updater", TaskContent="<Task>..</Task>"))
        self.assertEqual(n["_category"], "scheduled_task")
        self.assertEqual(n["TaskName"], r"\Updater")

    def test_powershell_4104_script_block(self):
        n = nrm.normalize(ev("powershell", 4104, ScriptBlockText="IEX $x", Path=""))
        self.assertEqual(n["_category"], "ps_script")
        self.assertEqual(n["ScriptBlockText"], "IEX $x")
        self.assertNotIn("Path", n)   # empty path must not be mapped


class DefenderAsr(unittest.TestCase):
    def test_1121_is_block_and_1122_is_audit(self):
        b = nrm.normalize(ev("defender", 1121, ID="rule-guid"))
        a = nrm.normalize(ev("defender", 1122, ID="rule-guid"))
        self.assertEqual(b["Action"], "block")
        self.assertEqual(a["Action"], "audit")
        self.assertEqual(a["_category"], "defender_asr")

    def test_spaced_field_names_are_found(self):
        n = nrm.normalize(ev("defender", 1122, **{"Process Name": "rundll32.exe",
                                                  "Target Commandline": "rundll32 comsvcs.dll"}))
        self.assertEqual(n["ProcessName"], "rundll32.exe")
        self.assertEqual(n["CommandLine"], "rundll32 comsvcs.dll")


class Unmapped(unittest.TestCase):
    def test_unknown_event_returns_none(self):
        self.assertIsNone(nrm.normalize(ev("security", 9999, X="1")))
        self.assertIsNone(nrm.normalize(ev("defender", 1116, X="1")))  # detection, not ASR

    def test_bad_event_id_returns_none(self):
        self.assertIsNone(nrm.normalize(SimpleNamespace(source="system", event_id="abc", data={})))

    def test_normalize_many_drops_unmapped(self):
        out = nrm.normalize_many([ev("system", 7045, ServiceName="a", ImagePath="b"),
                                  ev("security", 9999),
                                  ev("powershell", 4104, ScriptBlockText="x")])
        self.assertEqual([o["_category"] for o in out], ["service_install", "ps_script"])

    def test_empty_input(self):
        self.assertEqual(nrm.normalize_many([]), [])
        self.assertEqual(nrm.normalize_many(None), [])


if __name__ == "__main__":
    unittest.main()
