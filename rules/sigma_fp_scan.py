"""
Live false-positive study for the Sigma rule set, against this machine's own benign telemetry.

This is the counterpart of rules/fp_scan.py (which measures the YARA rules against a goodware file
corpus). It was previously impossible: the rules were written in the Sysmon taxonomy, and Sysmon
could not be installed on the measurement VM. With collect/normalize.py mapping native Windows
channels onto that taxonomy, the rules can now be run over ordinary day-to-day telemetry with no
agent at all - which is exactly what a false-positive study needs.

Method
------
  1. Read every readable channel for the last N days (default 7) through collect/log_collector.
     The window is normal desktop activity, with no attack simulation in it.
  2. Normalize each record to the Sigma taxonomy (collect/normalize.py).
  3. Evaluate every rule against the events of its own logsource category only.
  4. Any match is a FALSE POSITIVE by construction, because the corpus is benign.

Channels the account cannot read (Security needs administrator plus an audit policy) are reported as
"unavailable" rather than silently counted as zero: a rule with no corpus has NOT been FP-tested, and
the report must say so instead of claiming a clean result.

Run from repo root:
    python rules/sigma_fp_scan.py                 # last 7 days
    python rules/sigma_fp_scan.py --days 30       # longer window
    python rules/sigma_fp_scan.py --show-hits 5   # print sample matches per rule
"""
from __future__ import annotations
import argparse
import glob
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import yaml
except Exception as e:  # pragma: no cover
    print("pyyaml required:", e)
    sys.exit(2)

import common
from collect import log_collector as lc
from collect import normalize as nrm
from rules.sigma_validate import SIGMA_GLOB, rule_category, rule_matches

# Channel -> the collector that reads it, for the availability report.
CHANNELS = [
    ("defender", "defender_log", lc.collect_defender_events),
    ("system", "system_log", lc.collect_system_events),
    ("powershell", "powershell_log", lc.collect_powershell_events),
    ("security", "security_log", lc.collect_security_events),
    ("sysmon", "sysmon_log", lc.collect_sysmon_events),
]


def load_rules() -> list[tuple[str, dict]]:
    out = []
    for path in sorted(glob.glob(SIGMA_GLOB)):
        stem = os.path.splitext(os.path.basename(path))[0]
        with open(path, encoding="utf-8") as fh:
            out.append((stem, yaml.safe_load(fh)))
    return out


def gather(cfg: dict, days: int):
    """Collect and normalize benign telemetry. Returns (events, availability)."""
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    s, e = start.isoformat(), end.isoformat()

    events, availability = [], {}
    for name, cfg_key, fn in CHANNELS:
        configured = bool((cfg.get("evidence") or {}).get(cfg_key))
        if not configured:
            availability[name] = "not configured"
            continue
        raw = fn(s, e, cfg)
        if not raw:
            # Empty is ambiguous: an unreadable channel and a quiet channel look the same here.
            availability[name] = "0 records (absent, unreadable, or quiet)"
        else:
            availability[name] = f"{len(raw)} records"
        events.extend(raw)

    normalized = nrm.normalize_many(events)
    return normalized, availability


def scan(normalized: list[dict], rules, show_hits: int = 0):
    by_cat = Counter(ev.get("_category") for ev in normalized)
    hits = defaultdict(list)
    for stem, rule in rules:
        cat = rule_category(rule)
        for ev in normalized:
            if ev.get("_category") != cat:
                continue
            try:
                if rule_matches(rule, ev):
                    hits[stem].append(ev)
            except Exception:
                continue
    return by_cat, hits


def main() -> int:
    ap = argparse.ArgumentParser(description="Live Sigma false-positive study on benign telemetry")
    ap.add_argument("--days", type=int, default=7, help="look-back window in days (default 7)")
    ap.add_argument("--show-hits", type=int, default=0, help="print up to N sample matches per rule")
    args = ap.parse_args()

    cfg = common.load_config()
    rules = load_rules()
    print(f"Sigma live FP study - benign telemetry, last {args.days} day(s)\n")

    normalized, availability = gather(cfg, args.days)

    print("Telemetry channels:")
    for name, state in availability.items():
        print(f"  {name:12s} {state}")

    by_cat, hits = scan(normalized, rules, args.show_hits)
    print(f"\nNormalized events: {len(normalized)}")
    for cat, n in sorted(by_cat.items()):
        print(f"  {cat:18s} {n}")

    print("\nPer-rule result (any match on this corpus is a false positive):")
    untested, fp_total = [], 0
    for stem, rule in rules:
        cat = rule_category(rule)
        corpus = by_cat.get(cat, 0)
        n = len(hits.get(stem, []))
        fp_total += n
        if corpus == 0:
            untested.append((stem, cat))
            verdict = "NOT TESTED (no events of this category in the corpus)"
        else:
            verdict = f"FP={n} / {corpus} events"
        print(f"  {stem:52s} {verdict}")
        if n and args.show_hits:
            for ev in hits[stem][: args.show_hits]:
                detail = {k: v for k, v in ev.items() if not k.startswith("_")}
                print(f"      - {ev.get('_source')} {ev.get('_event_id')} {detail}")

    tested = len(rules) - len(untested)
    print(f"\nSummary: {tested}/{len(rules)} rules exercised against real benign telemetry; "
          f"{fp_total} false positive(s).")
    if untested:
        print("Not exercised (channel unavailable on this host - needs administrator/audit policy "
              "or an agent):")
        for stem, cat in untested:
            print(f"  - {stem} ({cat})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
