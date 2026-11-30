"""
M3 — Atomic runner. Specification: docs/specs/M3-atomic_runner.md

Wraps Invoke-AtomicRedTeam: loads the module, runs Invoke-AtomicTest <id>, and returns the start/end times
and exit status for use by the scorer/fidelity.
SAFETY NOTE: invasive techniques may only be run on cloud-vm (see docs/SAFETY.md).
"""
from __future__ import annotations
import re
from dataclasses import dataclass

import common

# Invasive techniques: only run when machine_label == "cloud-vm".
INVASIVE_TECHNIQUES = {
    "T1003", "T1003.001",
    "T1562", "T1562.001",
    "T1547", "T1547.001",
    "T1053", "T1053.005",
    "T1555",
}

CLOUD_LABEL = "cloud-vm"

# On a non-cloud-vm machine the trigger now REALLY runs the technique (cleanup=False),
# so only this harmless-discovery allowlist may detonate live; every other technique -
# invasive or not - is blocked, matching the dev-win11 boundary in docs/SAFETY.md. The
# full G1-G5 matrix is measured on cloud-vm.
SAFE_DEV_TECHNIQUES = {"T1082", "T1057"}


@dataclass
class AtomicResult:
    technique_id: str
    test_number: int | None
    started_iso: str
    ended_iso: str
    ran: bool            # whether the technique executed (for fidelity)
    exit_ok: bool
    stdout: str = ""
    stderr: str = ""


def is_invasive(technique_id: str) -> bool:
    """True if the id is in INVASIVE_TECHNIQUES or starts with one of the ids in it."""
    tid = (technique_id or "").strip().upper()
    return any(tid == t or tid.startswith(t) for t in INVASIVE_TECHNIQUES)


def _allowed_on_dev(technique_id: str) -> bool:
    """True if this technique may run LIVE on a non-cloud-vm machine (safe discovery only)."""
    tid = (technique_id or "").strip().upper()
    base = tid.split(".")[0]
    return (tid in SAFE_DEV_TECHNIQUES or base in SAFE_DEV_TECHNIQUES) and not is_invasive(tid)


def build_command(technique_id: str, test_number=None, get_prereqs=False,
                  cleanup=False) -> str:
    """Build the PowerShell command.

    cleanup=False runs the TECHNIQUE itself (the attack); cleanup=True runs ONLY the
    atomic's cleanup commands. Invoke-AtomicTest's -Cleanup is a standalone cleanup MODE,
    not "run then clean" - so the orchestrator triggers the attack first (cleanup=False)
    and runs a SEPARATE cleanup pass (cleanup=True) afterwards. Passing -Cleanup on the
    trigger would run the cleanup commands without ever executing the technique.
    """
    # Only allow safe characters in the id to prevent command injection.
    if not re.fullmatch(r"T\d{4}(\.\d{3})?", technique_id):
        raise ValueError(f"invalid technique id: {technique_id!r}")
    cmd = f"Import-Module Invoke-AtomicRedTeam; Invoke-AtomicTest {technique_id}"
    if test_number is not None:
        cmd += f" -TestNumbers {int(test_number)}"
    if get_prereqs:
        cmd += " -GetPrereqs"
    if cleanup:
        cmd += " -Cleanup"
    return cmd


def invoke_atomic(technique_id: str, *, test_number=None, get_prereqs=False,
                  cleanup=False, cfg=None) -> AtomicResult:
    """Run one Atomic test by technique id. cleanup=False runs the attack; cleanup=True runs
    only the atomic's cleanup commands. The non-cloud-vm safety block is applied either way."""
    if cfg is None:
        cfg = common.load_config()
    label = (cfg.get("environment") or {}).get("machine_label")

    if label != CLOUD_LABEL and not _allowed_on_dev(technique_id):
        now = common.utcnow_iso()
        why = ("invasive technique" if is_invasive(technique_id)
               else "only T1082/T1057 discovery may run live off cloud-vm")
        return AtomicResult(
            technique_id=technique_id, test_number=test_number,
            started_iso=now, ended_iso=now, ran=False, exit_ok=False,
            stderr=(f"blocked on non-cloud-vm machine (machine_label={label}): {why}; "
                    "see docs/SAFETY.md"),
        )

    try:
        cmd = build_command(technique_id, test_number, get_prereqs, cleanup)
    except ValueError as e:
        now = common.utcnow_iso()
        return AtomicResult(technique_id, test_number, now, now,
                            ran=False, exit_ok=False, stderr=str(e))

    started = common.utcnow_iso()
    try:
        cp = common.run_powershell(cmd)
    except Exception as e:  # do not crash: PowerShell missing, timeout...
        ended = common.utcnow_iso()
        return AtomicResult(technique_id, test_number, started, ended,
                            ran=False, exit_ok=False, stderr=f"{type(e).__name__}: {e}")
    ended = common.utcnow_iso()

    out = cp.stdout or ""
    err = cp.stderr or ""
    exit_ok = cp.returncode == 0
    # Invoke-AtomicTest can exit 0 while only printing a failure to stdout (e.g. the atomic for the
    # technique is NOT installed on this host) -> that is NOT a real execution. Counting it as 'ran'
    # would mis-score the measurement as not_detected even though the technique never fired. Require
    # the positive "Executing test" marker Invoke-AtomicTest prints when it actually runs a test, and
    # reject the known not-run phrases, so a missing/failed atomic is correctly flagged ran=False.
    low = (out + " " + err).lower()
    executed = ("executing test" in low) or ("done executing test" in low)
    looks_failed = any(p in low for p in (
        "unable to find", "does not exist", "no atomics", "no atomic test",
        "cannot find path", "atomics file", "missing from the following path"))
    ran = exit_ok and bool(out.strip()) and executed and not looks_failed
    return AtomicResult(technique_id, test_number, started, ended,
                        ran=ran, exit_ok=exit_ok, stdout=out, stderr=err)
