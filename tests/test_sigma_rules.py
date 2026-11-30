"""
Validation of the Sigma rules (M11) as unit tests.

Each rule must:
  * fire on a synthetic event modelling the measured atomic behaviour (true positive),
  * stay silent on a benign event (no false positive), and
  * be reachable from a NATIVE Windows channel through collect/normalize.py — i.e. the rule works
    with no Sysmon agent, which is what unblocked live validation of the rule set.

A live false-positive study against this machine's real telemetry is rules/sigma_fp_scan.py; it is
not run here because its corpus depends on the host and on administrator rights.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import yaml  # noqa: F401
    HAVE_YAML = True
except Exception:
    HAVE_YAML = False


@unittest.skipUnless(HAVE_YAML, "pyyaml not installed")
class SigmaLogic(unittest.TestCase):
    def setUp(self):
        from rules import sigma_validate
        self.sv = sigma_validate
        self.results = sigma_validate.validate_all(verbose=False)

    def test_rules_found(self):
        self.assertGreaterEqual(len(self.results), 11, "expected the full supplementary rule set")

    def test_every_rule_fires_on_positive_and_not_on_benign(self):
        for stem, tp, fp, status, _native in self.results:
            self.assertNotEqual(status, "NO TEST CASE", f"{stem}: add a validation case")
            self.assertTrue(tp, f"{stem}: rule did not fire on its positive event")
            self.assertFalse(fp, f"{stem}: rule false-fired on the benign event")
            self.assertEqual(status, "OK", f"{stem}: {status}")

    def test_every_rule_is_reachable_from_native_telemetry(self):
        for stem, _tp, _fp, _status, native in self.results:
            self.assertTrue(
                str(native).startswith("OK"),
                f"{stem}: not reachable from a native Windows channel ({native})")

    def test_gap_techniques_all_have_a_rule(self):
        """Every measured Axis-B technique must be covered by at least one rule: the six verified
        gaps as gap-fillers, and the three narrowly-caught techniques (T1003.001, T1555, T1218.010)
        as defence-in-depth."""
        import glob
        tags = set()
        for path in glob.glob(self.sv.SIGMA_GLOB):
            with open(path, encoding="utf-8") as fh:
                rule = yaml.safe_load(fh)
            tags.update(str(t).lower() for t in (rule.get("tags") or []))
        # six verified gaps
        for technique in ("t1082", "t1057", "t1059.003", "t1547.001", "t1053.005", "t1140"):
            self.assertIn(f"attack.{technique}", tags,
                          f"measured gap {technique.upper()} has no supplementary rule")
        # three defence-in-depth (Defender catches these only narrowly)
        for technique in ("t1003.001", "t1555", "t1218.010"):
            self.assertIn(f"attack.{technique}", tags,
                          f"defence-in-depth technique {technique.upper()} has no rule")


if __name__ == "__main__":
    unittest.main()
