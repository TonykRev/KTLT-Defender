# CLAUDE.md — Project Memory (read at the start of every session)

> **ALWAYS read `docs/PLAN.md` + `docs/SAFETY.md` BEFORE doing anything.**
> This file is kept brief and is updated whenever an important decision is locked in or progress is frozen.

## 🎯 Project goal
Build an **automated tool to evaluate the attack-detection capability of Windows Defender on Windows 11**,
and **build a supplementary detection rule set** (YARA/Sigma) for the samples Defender misses.
KTLT course — Academy of Cryptography Techniques (Học viện Kỹ thuật Mật mã). Team of 4 (Trần Quang Huy + 3 others). Supervisor: Nguyễn Mạnh Thắng.
Public repo: https://github.com/TonykRev/KTLT-Defender

## 🧭 Working method (locked in)
- **Opus = lead/orchestrator**: architecture, contracts, core parts (scorer, fidelity, run_measure, reset), review, integration, report.
- **Sonnet/Haiku subagents = workers** that code modules per spec. **DO NOT use opencode/DeepSeek.**
- ⑤ When dispatching subagents: subagents **cannot read the conversation**, they only read the files they are pointed to → always state clearly
  *"follow the spec in `docs/specs/Mx-….md`"* and name the specific input/output files.

## 🔬 Measurement design (locked in)
- **2 axes:** Axis A = 4 C# payload variants (v0 bare, v1 string-encoded, v2 disk-exec, v3 memory-exec);
  Axis B = Invoke-AtomicRedTeam across 5 groups **G1–G5** mapped to MITRE ATT&CK.
- **4 scoring states:** `error` / `inconclusive` / `detected` / `not_detected`.
- **Evidence (5 channels, tiered by cost to enable — see `collect/normalize.py`):**
  `Microsoft-Windows-Windows Defender/Operational` (1006/1015/1116/1117/1118/1119/**1121/1122**/5013…),
  `System` 7045, `PowerShell/Operational` 4104 — tier 0, no admin; `Security` 4688/4697/4698/4657/4656/4663 —
  tier 1, needs `vm/enable_telemetry.ps1`; Sysmon — tier 2, optional.
- **Traceability:** each measurement = sample SHA-256 + timestamp + Defender signature version → `runs`/`measurements` tables.

## 🧱 Code conventions
- **Python 3.12**, standard library + `pyyaml` only. **Tests with `unittest`** (not pytest): `python -m unittest`.
- **Bootstrap: `setup.ps1`** (one command) installs deps (`requirements.txt` = pyyaml; `requirements-report.txt`
  = python-docx/python-pptx/yara-python), verifies `csc.exe`/`MpCmdRun.exe`, makes runtime dirs, smoke-checks.
  Flags: `-Venv` `-Minimal` `-Test` `-WithAtomic`. Installs software only; touches no Defender/security setting.
- Windows interactions (Get-WinEvent, csc, MpCmdRun) are invoked via `common.run_powershell()`; **all SQL must be parameterized**.
- **state** must be ∈ `{error, inconclusive, detected, not_detected}` (db_writer asserts this).
- **EICAR is encoded as XOR(0x5A)+Base64 in source** → repo & binaries stay clean (Defender raises no flag on the source/clone).
  Only when *running* v0/v2 is plain EICAR dropped to disk → Defender's reaction is the measurement itself.
- Compile with **csc.exe .NET Framework v4.0.30319** (no Visual Studio / .NET SDK needed).
- Local git identity: `KTLT Defender Dev <dev@localhost>`. Commit per phase/wave, with English commit descriptions.

## 🛡️ Safety boundary (full details in `docs/SAFETY.md`)
`config.yaml → environment.machine_label` controls the safety lock:
- **🟢 `dev-win11` (this machine, default):** ONLY build, smoke test, static scan (MpCmdRun), and at most 1–2 harmless Atomic
  discovery tests (T1082/T1057). `atomic_runner` **BLOCKS** all invasive techniques; `reset.ps1` **does NOT** touch Defender/logs.
- **🔴 `cloud-vm`:** where real invasive techniques run (LSASS T1003, disabling Defender T1562, persistence T1547/T1053, cred T1555)
  and **all official Chapter 4 measurements**. Network-isolated VM with a clean snapshot.

## 📌 STATUS (updated at the end of each phase)
_Updated: 2026-11-27_
- ✅ **Phase 0** — Foundation: schema + config + docs + specs + git. Pushed to GitHub.
- ✅ **Phase 1** — Parallel build (safe part): `log_collector`(M5), `db_writer`(M8), `scorer`(M7),
  `fidelity`(M6) + **21 unit tests pass**; payloads v0–v3 + `build.ps1` (clean compile, 4608 B); `atomic_runner`(M3)
  with a guard that blocks invasive techniques; scenarios G1–G5 + `reset.ps1` with dev/cloud locks.
- ✅ **Phase 2 — FULLY DONE** (2026-11-27). Integration: `run_measure.py`(M10) orchestration loop implemented
  (reset → build/arm → trigger → collect → score → write DB) with a safe **dry-run default** (`--yes` required for live).
  **Validated end-to-end on dev-win11:**
  - Axis A static, **all 4 variants** (run_id=2): v0 **detected**, v1 **not_detected**, v2 **detected**, v3 **not_detected**
    (fidelity 1.0 each) → signature catches on-disk plaintext (v0/v2), misses obfuscation (v1) & fileless (v3). Core thesis proven.
  - Axis B behavior **dry-run** (G1–G5, 11 techniques): all 5 invasive techniques correctly `[WILL BE BLOCKED on dev]`.
    Live invasive behavior is deferred to cloud-vm by design (Phase 3).
  - `tests/test_run_measure.py` added → **38 unit tests pass** (was 27; orchestrator now covered).
  - Evidence in `report/evidence/` (`00_SMOKE_TEST_SUMMARY.md` + 01–08).
  - **Finding for Phase 3:** detection came only from the on-demand MpCmdRun scan; `-DisableRemediation` (detect-only) +
    RTP not scanning-on-write in-window ⇒ **no 1116/1117 Operational-log events**, and the dropped EICAR persisted. On the
    clean admin cloud-vm (no exclusions), run some measurements **without** `-DisableRemediation` to exercise the RTP layer
    and emit 1116/1117 telemetry.
- ✅ **Phase 3 — MEASUREMENT COMPLETE & VALIDATED** on cloud-vm (driven from on-prem via cross-session
  messaging to the "setup VM" Claude). Evidence `report/evidence/09–18`.
  - **Axis B final (validated): of 11 techniques, Defender stopped 2 and missed 9.** The 2 wins are
    **T1059.001** (AMSI blocked Mimikatz → detected) and **T1562.001** (Tamper Protection blocked the
    disable → verified directly, evidence 17). The 9 gaps: T1082/T1057/T1218.010/T1059.003/T1547.001/
    T1053.005/T1003.001/T1555/T1140.
  - **Install-check validated every result:** 10/11 atomics were installed; **only T1562.001 was
    missing**, which (via the bug below) had produced a false not_detected at run_id 11 — now corrected.
    All other measurements used installed atomics and stand.
  - **Scorer + runner hardened** on real data: layer-by-axis; a Defender block = detection; and
    **`atomic_runner` no longer counts a non-run as `ran`** (requires the "Executing test" marker,
    rejects "does not exist" — a missing atomic now scores inconclusive/error, not a false
    not_detected). **59 tests**.
  - **Cloud-ON spot-check (run_id 9): delta 0/3** (control fired `2010` cloud events) and **ASR
    spot-check (run_id 10): LSASS still not_detected** (no 1121) → the 9 gaps are real, not a cloud/ASR
    artifact.
  - **T1562.001 methodology:** scored by direct **RTP-state** verification (`vm/watch_rtp.ps1`), not the
    event-window pipeline (reset.ps1's own 5013 noise confounds impair-defenses scoring). Documented.
  - **Report caveats:** scoped to Atomic **test#1**; default-ish consumer config; fidelity proves each
    atomic *ran*, not that the malicious *effect* occurred. All runs fidelity=1.0, boxes reverted.
- ✅ **Phase 4 — COMPLETE** (2026-11-27). All deliverables built and verified.
  - **M11 rule set** (`rules/`): 2 YARA (v1 encoded sample, v3 fileless loader) + 7 Sigma, each tied to a
    run_id gap; `rules/README.md` maps them. **YARA validated live:** fires 5/5 on real samples/loaders,
    **goodware FP = 0 / 12,450 files** (`rules/fp_scan.py`, evidence 13) → precision/recall = 1.0.
  - **M12 `report/generate.py` DONE:** reads `db/results.sqlite` (rebuilt by `report/reconstruct_db.py`
    from the validated Phase-3 data) → Chapter-4 tables 4.1–4.5 (Markdown + CSV) in `report/out/`.
  - **Sigma logic-validated** (`rules/sigma_validate.py` + `tests/test_sigma_rules.py`): 7/7 fire on
    crafted positive events, silent on benign. Live-telemetry TP/FP still **blocked** (Sysmon unavailable
    on the VM, image-level bug) — documented as a limitation, not a gap in the rules.
  - **Mitigation mapping** (`report/mitigation_mapping.md`): technique → Defender layer → ASR → MITRE →
    supplementary rule.
  - **Report** `report/KTLD_Report.docx` (+ `.md` source): English, 7 chapters, 14 tables, TOC.
  - **Slides** `report/KTLD_Slides.pptx` (built by `report/build_slides.py`): English, **25 slides**
    (expanded from 14 via a 4-designer+critic workflow; agenda, 3 dividers, per-layer, evidence,
    2-wins, 9-gaps-by-tactic, Axis-A interpretation; speaker notes on every slide). NOTE: no visual
    render-QA on this host (no LibreOffice) — content/structure checked; open in PowerPoint for layout.
  - **61 unit tests pass.** 3 commits (dc465a9, c718405, d834bc9) await manual `git push origin main`.

- ✅ **Phase 5 — TELEMETRY EXPANSION (direction B: widen the rule set's input)** (2026-11-29). Evidence 19.
  - **Collector 2 → 5 channels:** Defender Operational (now incl. **ASR 1121/1122**), **System 7045**,
    **PowerShell 4104**, **Security 4688/4697/4698/4657/4656/4663**, Sysmon. `log_collector` now
    captures **EventData** fields, not just Message, and takes a per-channel event-id filter.
  - **`collect/normalize.py` (NEW)** maps native events → the Sigma taxonomy, i.e. does what a Sigma
    backend does. **This removes the Sysmon dependency** that had blocked all live rule validation.
    Channels are **tiered**: 0 = default Win11 no admin, 1 = admin + audit policy, 2 = agent.
  - **Sigma 7 → 11 rules. All 9 measured gaps now covered (was 7/9):** new `ktld_t1140_deobfuscate_decode`
    (PowerShell 4104 — script *content*, which process telemetry never carries) and
    `ktld_t1555_credentials_from_password_stores` (4688 command line) close the two that had no rule;
    plus `ktld_t1543_003_service_install` (7045, coverage extension — **not** a measured run_id) and
    `ktld_asr_audit_not_enforced` (1122 = ASR matched but in audit mode; 1121 deliberately ignored
    since an enforced block is a Defender win already scored as `detected`).
  - **Validation:** `sigma_validate.py` now checks logic **+ native-feed reachability** → **11/11**.
    `rules/sigma_fp_scan.py` (NEW) runs the **first-ever live Sigma FP study**: **0 FP**, but honestly
    only **2/11 rules had a corpus** (436 real script blocks, 2 service installs) — `Security` is
    unreadable without admin, so 9 rules report **NOT TESTED**, not clean.
  - `vm/enable_telemetry.ps1` (NEW) turns on the tier-1 channels (`-Apply`/`-Revert`, backs up the
    audit policy). It only **adds** auditing, changes no security control → allowed on dev-win11.
  - **AMSI limitation found & documented:** `Microsoft-Windows-AMSI/Operational` does **not exist** on
    this build → AMSI content is unreachable from a plain channel; 4104 + Defender 1116/1117 used instead.
  - **89 unit tests pass** (was 61); `tests/test_normalize.py` NEW. Report `.md` + `build_slides.py`
    updated for the new coverage; deck rebuilt (26 slides, 0 off-canvas).
  - **`report/build_report_docx.py` NEW** — renders `KTLD_Report.md` → `KTLD_Report.docx` (Word TOC
    field, 14 tables, A4/2cm, Cambria+Calibri). **The `.md` is now the single source of truth**: the
    `.docx` is generated, never hand-edited, so the two can no longer drift. `.docx` rebuilt and
    verified: 50 headings / 14 tables / 66 list items, word-count ratio 1.00 vs source, no table
    wider than the text area. Optional report deps recorded in `requirements.txt` (python-docx,
    python-pptx) — the measurement tool itself still needs only `pyyaml`.

- ⚠️ **Phase 6 — CRITICAL TRIGGER BUG FIXED** (2026-11-30). The automated Axis-B trigger was
  broken: `run_measure.measure_one` called `atomic_runner.invoke_atomic(... )` with the default
  `cleanup=True`, i.e. it ran **`Invoke-AtomicTest <id> -TestNumbers <n> -Cleanup`** — and `-Cleanup`
  is a standalone cleanup MODE that runs the atomic's cleanup commands **without executing the
  technique**. So `python run_measure.py --all-behavior --yes` as committed triggered *nothing* on
  the behaviour axis (the project's own T1562 runbook correctly used `-Cleanup` as a separate second
  step; a unit test even asserted `-Cleanup` on the trigger, locking the bug in). **Fix:** trigger now
  runs the attack (`cleanup=False`), with a **separate `-Cleanup` pass AFTER evidence collection**;
  defaults flipped to `cleanup=False`; dev guard **tightened** to a `SAFE_DEV_TECHNIQUES={T1082,T1057}`
  allowlist so the now-live trigger can't detonate e.g. T1059.001 (Mimikatz) on dev-win11. **93 tests**
  (+4). Files: `engine/atomic_runner.py`, `run_measure.py`, `tests/test_atomic_runner.py`,
  `tests/test_run_measure.py`, `docs/specs/M3-atomic_runner.md`.
  - **Impact on results — MUST re-validate before the defense.** The reported **18.2%** was NOT
    produced by the committed tool: `db/results.sqlite` is hand-reconstructed by `report/reconstruct_db.py`
    from the Phase-3 evidence, and that evidence shows **real attacks fired on cloud-vm** (T1059.001 →
    1116/1117 AMSI @3.8 s), which the `-Cleanup`-only path could not produce — so the numbers most
    likely came from real (manual) runs while the committed pipeline was broken. The cloud-vm held the
    authoritative raw DB, not available here, so this cannot be fully confirmed on-prem. **Next:** re-run
    the behaviour axis on cloud-vm with the fixed trigger and confirm the marker `Executing test` is
    present, T1059.001 stays detected, and ≥2 gaps (T1082, T1003.001) stay not_detected. If they
    reproduce, 18.2% stands AND is now tool-generated; if a "gap" flips, the result is corrected.

- ✅ **Phase 7 — AXIS B RE-VALIDATED ON CLOUD-VM & DELIVERABLES REBUILT** (2026-11-30). The cloud-vm
  re-ran Axis B with the fixed trigger (run_id 5 + isolation runs 9–14, HEAD 489d9d9, sig 1.463.537.0;
  evidence 20 on the VM). **The trigger bug HAD inflated the gaps.** Verified headline:
  **Defender stopped 5 of 11 (45.5%), missed 6** — was 2/11 (18.2%).
  - **3 false gaps → detections** (self-attributed by threat name, in isolation): **T1003.001** LSASS
    (behaviour monitor, HackTool:Win32/DumpLsass.E, 2/2), **T1555** WCM dump (AMSI, WinCred!MTB, Atomic
    **test #2**), **T1218.010** Regsvr32 (file/RTP sig on the `.sct`, Backdoor:JS/Relvelshe.A — **first
    encounter only**, not reproducible after remediation; user chose to classify it detected).
  - **1 false positive removed:** a T1059.003 "hit" was T1059.001's Mimikatz **remediation bleeding into
    the 20 s window** → window-contamination; isolation 3/3 not_detected → stays a gap.
  - **2 inconclusive resolved:** wrong Atomic test # — T1057 test#1 is Linux-only, T1555 test#1 needs
    Word → both use **test #2** now (scenario yamls updated).
  - **Verified 6 gaps:** T1082, T1057, T1059.003, T1547.001, T1053.005, T1140. **5 Defender wins:**
    T1059.001, T1003.001, T1555, T1218.010 (detected) + T1562.001 (Tamper).
  - **Finding:** the scorer credits ANY in-window 1116/1117 without checking the threat names the current
    technique → contamination risk. Self-attribution was manual here; **automating it in the scorer is a
    follow-up.** The old cloud-ON/ASR spot-checks ran through the buggy trigger → **invalidated, removed**
    from `reconstruct_db.py` + report (re-running them is future work).
  - **Deliverables rebuilt & consistent (45.5% / 5-of-11 / 6 gaps + 3 defence-in-depth):**
    `reconstruct_db.py` + Ch.4 tables (Table 4.3 = 5 detected / 6 gaps / 45.5%, Table 4.4 superseded),
    `KTLD_Report.md` → `.docx` (13 tables now; spot-check tables gone, attribution table added),
    `build_slides.py` → `.pptx` (26 slides, **0 off-canvas**; slides 15–19, 22–25 rewritten), plus
    `mitigation_mapping.md`, `rules/README.md` (3 rules reframed gap-filler → **defence-in-depth**).
    **93 tests pass.**

**Next task:** **Open `report/KTLD_Report.docx` in Word once and accept the "update fields" prompt** so
the TOC fills in, then eyeball layout (no LibreOffice on this host). Optional, high value for the
defense: have the cloud-vm **re-run the cloud-ON/ASR spot-checks against the 6 verified gaps**, and
consider **automating threat-name self-attribution in the scorer**. Commits await manual
`git push origin main`.

## 🔁 Habit for updating this file
- Lock in an important decision → record it in the matching section right away.
- End of session/phase → update the **STATUS** section (done / in progress / next task / notes).
- **When a phase is finished → commit + push to GitHub right away.**
