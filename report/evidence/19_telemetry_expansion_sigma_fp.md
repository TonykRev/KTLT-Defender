# Evidence 19 — Telemetry expansion (direction B: widen the rule set's input)

Host: dev-win11 (non-elevated session). Date: 2026-11-29.

## Why
The supplementary Sigma rules were written in the Sysmon taxonomy, and Sysmon could not be
installed on the measurement VM (image-level bug), so the rule set had never been run against
real telemetry. Widening the collector to native Windows channels and adding a normalizer
(collect/normalize.py) removes that dependency: the same rules now evaluate on Security /
System / PowerShell / Defender events with no third-party agent.

## Channel availability measured on this host
```
Security                                           NOT READABLE (needs administrator) or NOT PRESENT
System                                             enabled=True records=16384
Microsoft-Windows-PowerShell/Operational           enabled=True records=1294
Microsoft-Windows-Windows Defender/Operational     enabled=True records=3598
Microsoft-Windows-AMSI/Operational                 NOT READABLE (needs administrator) or NOT PRESENT
Microsoft-Windows-Sysmon/Operational               NOT READABLE (needs administrator) or NOT PRESENT
```

AMSI note: `Microsoft-Windows-AMSI/Operational` does not exist on this build, so AMSI content
is NOT obtainable from a plain Get-WinEvent channel. The practical substitutes the rule set
uses are PowerShell 4104 (script block text, which is what AMSI inspects) and Defender
1116/1117 (where the detection source names AMSI). This is a limitation, stated rather than
worked around.

## Rule validation — logic + native feed
```
Sigma validation � detection logic + native-telemetry feed:

  [OK ] ktld_asr_audit_not_enforced                          tp=True  benign_fp=False native=OK (tier 0, defender 1122)
  [OK ] ktld_t1003_001_lsass_memory_access                   tp=True  benign_fp=False native=OK (tier 1, security 4656)
  [OK ] ktld_t1053_005_scheduled_task                        tp=True  benign_fp=False native=OK (tier 1, security 4688)
  [OK ] ktld_t1057_process_discovery                         tp=True  benign_fp=False native=OK (tier 1, security 4688)
  [OK ] ktld_t1059_003_windows_command_shell                 tp=True  benign_fp=False native=OK (tier 1, security 4688)
  [OK ] ktld_t1082_system_information_discovery              tp=True  benign_fp=False native=OK (tier 1, security 4688)
  [OK ] ktld_t1140_deobfuscate_decode                        tp=True  benign_fp=False native=OK (tier 0, powershell 4104)
  [OK ] ktld_t1218_010_regsvr32_lolbin                       tp=True  benign_fp=False native=OK (tier 1, security 4688)
  [OK ] ktld_t1543_003_service_install                       tp=True  benign_fp=False native=OK (tier 0, system 7045)
  [OK ] ktld_t1547_001_registry_run_key                      tp=True  benign_fp=False native=OK (tier 1, security 4657)
  [OK ] ktld_t1555_credentials_from_password_stores          tp=True  benign_fp=False native=OK (tier 1, security 4688)

11/11 rules valid (fire on positive, silent on benign, reachable from native Windows telemetry)
```

## Live false-positive study on benign telemetry (previously impossible)

Corpus: this machine's own last 7 days of ordinary desktop activity. No attack simulation in
the window, so **any match is a false positive by construction**.
```
Sigma live FP study - benign telemetry, last 7 day(s)

Telemetry channels:
  defender     337 records
  system       2 records
  powershell   437 records
  security     0 records (absent, unreadable, or quiet)
  sysmon       0 records (absent, unreadable, or quiet)

Normalized events: 439
  ps_script          437
  service_install    2

Per-rule result (any match on this corpus is a false positive):
  ktld_asr_audit_not_enforced                          NOT TESTED (no events of this category in the corpus)
  ktld_t1003_001_lsass_memory_access                   NOT TESTED (no events of this category in the corpus)
  ktld_t1053_005_scheduled_task                        NOT TESTED (no events of this category in the corpus)
  ktld_t1057_process_discovery                         NOT TESTED (no events of this category in the corpus)
  ktld_t1059_003_windows_command_shell                 NOT TESTED (no events of this category in the corpus)
  ktld_t1082_system_information_discovery              NOT TESTED (no events of this category in the corpus)
  ktld_t1140_deobfuscate_decode                        FP=0 / 437 events
  ktld_t1218_010_regsvr32_lolbin                       NOT TESTED (no events of this category in the corpus)
  ktld_t1543_003_service_install                       FP=0 / 2 events
  ktld_t1547_001_registry_run_key                      NOT TESTED (no events of this category in the corpus)
  ktld_t1555_credentials_from_password_stores          NOT TESTED (no events of this category in the corpus)

Summary: 2/11 rules exercised against real benign telemetry; 0 false positive(s).
Not exercised (channel unavailable on this host - needs administrator/audit policy or an agent):
  - ktld_asr_audit_not_enforced (defender_asr)
  - ktld_t1003_001_lsass_memory_access (process_access)
  - ktld_t1053_005_scheduled_task (process_creation)
  - ktld_t1057_process_discovery (process_creation)
  - ktld_t1059_003_windows_command_shell (process_creation)
  - ktld_t1082_system_information_discovery (process_creation)
  - ktld_t1218_010_regsvr32_lolbin (process_creation)
  - ktld_t1547_001_registry_run_key (registry_set)
  - ktld_t1555_credentials_from_password_stores (process_creation)
```

## What this changes

| Before | After |
|---|---|
| Collector read 2 channels (Defender, Sysmon) | 5 channels (Defender, Sysmon, Security, System, PowerShell) |
| Rules consumed Sysmon fields only | `collect/normalize.py` maps native channels onto the same Sigma taxonomy |
| 7 Sigma rules; T1555 and T1140 had **no rule** | 11 rules; **9/9 measured gaps covered** |
| Sigma validated by logic only | Logic **+ native-feed reachability**, 11/11 |
| Live FP study: **blocked** (no Sysmon) | 2/11 rules exercised on real benign telemetry, **0 FP** |

## Honest limits of this evidence

1. **Only 2 of 11 rules were FP-tested here.** The `Security` channel is unreadable without
   administrator rights, so the seven `process_creation` rules, the `registry_set` rule and the
   `process_access` rule had no corpus. They are reported as NOT TESTED, not as clean.
   To exercise them: run `vm\enable_telemetry.ps1 -Apply -RegistrySacl` from an elevated
   PowerShell, let the machine run normally for a while, then re-run `rules\sigma_fp_scan.py`.
2. **The `service_install` corpus is tiny** (2 real service installations in 7 days). 0 FP on 2
   events is weak evidence; it is reported with its denominator rather than as a clean pass.
3. **T1003.001 still needs Sysmon EID 10 or an ASR rule.** Security 4656/4663 can carry the same
   LSASS handle access and the normalizer maps it, but Windows does not expose a SACL on the LSASS
   process object through `auditpol`, so the channel cannot simply be switched on.
4. **No ASR events exist on this host** (`1121`/`1122` absent — ASR is not configured here), so the
   ASR rule is validated by its native-feed case only.

## Reproduce

```
python rules\sigma_validate.py          # logic + native-feed reachability, 11/11
python rules\sigma_fp_scan.py --days 7  # live FP study on this host's benign telemetry
python -m unittest discover -s tests -t .
.\vm\enable_telemetry.ps1               # dry run; -Apply (elevated) to unlock the tier-1 channels
```
