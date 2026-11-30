# Work Packet M3 — Atomic Runner Wrapper

**Worker:** Sonnet. **Review:** Opus. **File:** `engine/atomic_runner.py` (stub + dataclass already exist).

## Goal
Wrap Invoke-AtomicRedTeam so it can trigger one technique by MITRE ID, returning start/end time and execution status.

## Approach
- Via `common.run_powershell`:
  - **Trigger (the attack):** `Import-Module Invoke-AtomicRedTeam; Invoke-AtomicTest <id> -TestNumbers <n> [-GetPrereqs]`
    — **`cleanup=False`, no `-Cleanup`**.
  - **Cleanup (separate pass):** `... Invoke-AtomicTest <id> -TestNumbers <n> -Cleanup` — `cleanup=True`.
- **Critical:** Invoke-AtomicTest's `-Cleanup` is a standalone cleanup *mode* — it runs ONLY the atomic's
  cleanup commands and **does not run the technique**. So the trigger must NOT pass `-Cleanup`; the orchestrator
  runs the attack first and a separate `-Cleanup` pass afterwards (`run/cleanup` kept separate, as below).
- Record `started_iso = utcnow` right before, and `ended_iso` right after (so the scorer can compute the log collection window).
- `ran`: requires the positive `Executing test` marker Invoke-AtomicTest prints only when a test truly runs
  (and rejects not-installed phrases) — a signal for fidelity.
- Keep `invoke` (run) and `cleanup` separate so the orchestrator controls them.

## SAFETY CONSTRAINTS (mandatory)
- The module MUST check `cfg['environment']['machine_label']`. Because the trigger now really runs the
  technique, a non-`cloud-vm` machine may run LIVE only the harmless-discovery allowlist
  `SAFE_DEV_TECHNIQUES = {T1082, T1057}`; **every other technique — invasive or not — is refused**, returning
  `AtomicResult(ran=False, exit_ok=False, stderr="blocked on non-cloud-vm machine ... see docs/SAFETY.md")`.
- The INVASIVE LIST (T1003, T1562, T1547, T1053, T1555, AMSI bypass...) is always blocked off cloud-vm; the
  allowlist narrows this further so e.g. T1059.001 (Mimikatz) cannot detonate on a dev machine.
- Full execution of the whole G1–G5 matrix is allowed only when `machine_label == cloud-vm`.
- Constants `INVASIVE_TECHNIQUES = {...}` and `SAFE_DEV_TECHNIQUES = {...}` are declared explicitly in the module.

## Acceptance
- `invoke_atomic("T1082", cfg=dev_cfg)` (harmless discovery) runs on the dev machine (if Invoke-Atomic is installed),
  or returns a clear error if it is not installed — it must NOT crash.
- `invoke_atomic("T1003.001", cfg=dev_cfg)` → blocked with a safety message.
- `tests/test_atomic_runner.py` mocks subprocess and covers the invasive-block branch.
