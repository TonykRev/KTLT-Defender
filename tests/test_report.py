"""
Integration test for the report pipeline (M12): reconstruct_db -> generate.

Rebuilds db/results.sqlite from the verified data and generates the Chapter 4 tables into a temp
dir, asserting the headline numbers match the verified tally (trigger fix 489d9d9 + the isolation /
threat-attribution verification round). Keeps report/generate.py honest against the committed data.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from report import reconstruct_db, generate


class ReportPipeline(unittest.TestCase):
    def test_reconstruct_and_generate(self):
        reconstruct_db.main()  # writes db/results.sqlite (gitignored)
        self.assertTrue(os.path.exists(reconstruct_db.DB_PATH))
        with tempfile.TemporaryDirectory() as tmp:
            out_md = generate.generate_report(db_path=reconstruct_db.DB_PATH, out_dir=tmp)
            text = open(out_md, encoding="utf-8").read()
        # Verified headline (trigger fix 489d9d9 + isolation/attribution): 5 detected/blocked, 6 gaps.
        self.assertIn("Detected / blocked by Defender: **5**", text)
        self.assertIn("Not detected (gaps): **6**", text)
        self.assertIn("45.5%", text)
        self.assertIn("T1059.001", text)
        self.assertIn("T1562.001", text)
        # The three techniques corrected from a false not_detected (the -Cleanup bug) to detected.
        for t in ("T1003.001", "T1555", "T1218.010"):
            self.assertIn(t, text)
        # YARA FP = 0%.
        self.assertIn("0.000%", text)


if __name__ == "__main__":
    unittest.main()
