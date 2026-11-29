# Supplementary detection rules (M11)

Rules that cover the techniques/samples **Windows Defender missed** in the KTLT-Defender
measurements. Each rule cites the measurement (run_id) that justifies it. Rules are `experimental`
until false-positive–tested against goodware (next step) and validated against the measured samples.

> Scope note: the Axis-B baseline (run_ids 5–8) ran with `cloud_protection=OFF`. A **cloud-ON
> spot-check (run_id 9, evidence 14) confirmed the gaps are real, not a config artifact**: with cloud
> protection demonstrably active (the control technique emitted cloud `2010` events), T1003.001 /
> T1547.001 / T1218.010 still scored not_detected — **delta = 0/3**. ASR rules were deliberately not
> evaluated and are the remaining Defender layer (noted per rule); these rules also stand for
> offline/air-gapped deployments.

## YARA — file/memory samples (Axis A)

| Rule file | Target | Technique | Gap it closes |
|---|---|---|---|
| `yara/ktld_encoded_sample.yar` | `sample_v1.bin` (XOR+Base64-encoded blob on disk) | T1027 | **v1** encoded sample → not_detected by MpCmdRun |
| `yara/ktld_payload_loader.yar` | v0–v3 loader `.exe` (embedded blob + decode routine) | T1027, T1620 | **v3** fileless loader → not_detected (catches it by its dropper) |

Defender **did** catch v0 and v2 (raw sample on disk), so no supplementary YARA rule is needed for
those. The rule files embed only the already-obfuscated blob and ordinary .NET strings, so they do not
themselves trip an AV scan (keeps the repo clean).

## Telemetry the rules run on

The rules are written in the standard Sigma taxonomy (`Image`, `CommandLine`, `TargetObject`, …),
which is normally populated by Sysmon. Sysmon could not be installed on the measurement VM, which
is what blocked live validation. A Sigma backend does not actually require Sysmon — it maps the
taxonomy onto whatever channel the SIEM holds — so `collect/normalize.py` is that mapping layer for
**native Windows channels**, and `collect/log_collector.py` now reads them:

| Tier | Cost to enable | Channel | Feeds |
|---|---|---|---|
| **0** | nothing — default Windows 11, no admin | Defender Operational `1116/1117/1121/1122/5013` | detection + **ASR block/audit** |
| **0** | nothing | System `7045` | `service_install` |
| **0** | partial — Windows always logs suspicious blocks | PowerShell Operational `4104` | `ps_script` |
| **1** | admin + audit policy (`vm/enable_telemetry.ps1`) | Security `4688` (with command line) | `process_creation` |
| **1** | admin + audit policy | Security `4697` / `4698` / `4657` | `service_install`, `scheduled_task`, `registry_set` |
| **1** | admin + a SACL Windows does not expose via `auditpol` | Security `4656/4663` | `process_access` (LSASS) |
| **2** | third-party agent | Sysmon `1/10/13` | all of the above |

`Microsoft-Windows-AMSI/Operational` does **not** exist on the measured Windows 11 build, so AMSI
content is not reachable from a plain event channel. The rule set uses PowerShell `4104` (the script
text AMSI inspects) and Defender `1116/1117` instead — stated as a limitation, not worked around.

Enable the tier-1 channels with `.\vm\enable_telemetry.ps1 -Apply -RegistrySacl` from an elevated
PowerShell (`-Revert` undoes it; the prior audit policy is backed up first). The script only **adds**
auditing — it changes no security control, so it is allowed on `dev-win11` as well as `cloud-vm`.

## Sigma — behaviour (Axis B)

| Rule file | Technique | Group | Telemetry | Gap it closes |
|---|---|---|---|---|
| `sigma/ktld_t1082_system_information_discovery.yml` | T1082 | G5 | 4688 / Sysmon 1 | Discovery → not_detected |
| `sigma/ktld_t1057_process_discovery.yml` | T1057 | G5 | 4688 / Sysmon 1 | Discovery → not_detected |
| `sigma/ktld_t1218_010_regsvr32_lolbin.yml` | T1218.010 | G5 | 4688 / Sysmon 1 | LOLBin proxy-exec → not_detected (**cloud delta=0, confirmed**) |
| `sigma/ktld_t1059_003_windows_command_shell.yml` | T1059.003 | G1 | 4688 / Sysmon 1 | cmd.exe execution → not_detected |
| `sigma/ktld_t1547_001_registry_run_key.yml` | T1547.001 | G4 | 4657 / Sysmon 13 | Run-key persistence → not_detected (**cloud delta=0, confirmed**) |
| `sigma/ktld_t1053_005_scheduled_task.yml` | T1053.005 | G4 | 4688 / 4698 | Scheduled-task persistence → not_detected |
| `sigma/ktld_t1003_001_lsass_memory_access.yml` | T1003.001 | G3 | Sysmon 10 / 4656 | LSASS dump → not_detected (**misses RTP + cloud + ASR, all confirmed**; primary gap-filler) |
| `sigma/ktld_t1140_deobfuscate_decode.yml` | T1140 | G5 | **PowerShell 4104** | Decode-then-execute → not_detected (**was uncovered**) |
| `sigma/ktld_t1555_credentials_from_password_stores.yml` | T1555 | G3 | **4688 (cmdline)** | Credential-store access → not_detected (**was uncovered**) |
| `sigma/ktld_t1543_003_service_install.yml` | T1543.003 | — | **System 7045** | Coverage extension, *not* a measured run_id (see below) |
| `sigma/ktld_asr_audit_not_enforced.yml` | T1562.001 (ASR) | — | **Defender 1122** | ASR matched but in audit mode → attack observed, not stopped |

**All 9 measured Axis-B gaps now have a rule** (was 7/9). `tests/test_sigma_rules.py` asserts this,
so the claim cannot silently rot.

### Deliberately not covered
- **T1543.003** is in the table as a *coverage extension*, not a gap-filler: it was **not** one of
  the 11 measured atomics, so no detection state exists for it. It is included because it is the
  persistence path adjacent to the two that were measured and missed, and because System 7045 costs
  nothing to collect.
- **T1562.001** (Impair Defenses, G2) — **Defender WIN**: Tamper Protection blocks the disable
  attempt (verified directly, evidence 17 — RTP never dropped, 5013 at trigger). The ASR rule above
  deliberately ignores `1121` (an enforced block) for the same reason: that is Defender succeeding,
  already scored as a detection, and flagging it again would double-count a win as a gap.
- **T1059.001** (PowerShell, G1) — Defender **detected** it (AMSI), so no rule needed.

## Detection baseline vs. gap (what Defender caught on its own)

| Measured | State | Covered by Defender? |
|---|---|---|
| Axis A v0 / v2 (raw sample on disk) | detected (static) | yes |
| Axis B T1059.001 (PowerShell) | detected (runtime/AMSI) | yes |
| Everything else measured so far | not_detected | **supplementary rules above** |

## Validation status

| Check | Script | Result |
|---|---|---|
| YARA true positive | `rules/fp_scan.py` | 5/5 on real samples and loaders |
| YARA false positive | `rules/fp_scan.py` | **0 / 12,450** goodware files (evidence 13) |
| Sigma detection logic | `rules/sigma_validate.py` | **11/11** fire on positive, silent on benign |
| Sigma native-feed reachability | `rules/sigma_validate.py` | **11/11** reachable from a native channel, no Sysmon |
| Sigma live false positive | `rules/sigma_fp_scan.py` | **0 FP**, but only **2/11** rules had a corpus (evidence 19) |

The live Sigma FP study is the one that used to be blocked. It now runs, but on a non-elevated host
only the `ps_script` and `service_install` corpora exist (436 and 2 real events respectively), so
nine rules are reported **NOT TESTED** rather than clean. Running `vm\enable_telemetry.ps1 -Apply`
elevated and re-running the scan after a period of normal use is what closes that.

## Next steps
1. Elevated run of `vm\enable_telemetry.ps1 -Apply -RegistrySacl`, then `rules\sigma_fp_scan.py`
   over several days of normal use, to put a real corpus behind the remaining nine rules.
2. Lift `experimental` on the rules whose FP denominator is large enough to justify it.
3. T1003.001 remains dependent on Sysmon EID 10 or an enforced ASR rule — revisit if Sysmon can be
   installed on a working VM image.
