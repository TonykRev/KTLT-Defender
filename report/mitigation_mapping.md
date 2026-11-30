# Mitigation mapping (Chapter 4 / recommendations)

For each measured technique: the Defender layer that stopped it (if any), the relevant Attack Surface
Reduction (ASR) rule and MITRE ATT&CK mitigation, and the supplementary KTLT rule that fills the gap.
Grounded in the verified measurements (evidence 09-20; the Axis B figures are the trigger-fix re-run,
with every detection confirmed in isolation and attributed to its own threat name); see `rules/README.md`.

## Legend
- **Layer** = the Defender component that produced (or could produce) the detection.
- **ASR** = a Microsoft Defender Attack Surface Reduction rule covering the technique (enterprise
  hardening, off by default on consumer Windows).
- **Supplementary** = the KTLT YARA/Sigma rule that closes the measured gap.

## Behavioural techniques (Axis B)

| Technique | Measured | Defender layer | ASR rule (GUID) | MITRE mitigation | Supplementary rule | Recommendation |
|---|---|---|---|---|---|---|
| T1059.001 PowerShell (Mimikatz) | **detected** | AMSI (runtime) | - | M1049 Antivirus/AMSI | - (covered) | Keep AMSI + script logging on |
| T1562.001 Impair Defenses | **blocked** | Tamper Protection | - | M1024 Restrict Registry / Tamper Protection | - (covered) | Keep Tamper Protection ON |
| T1003.001 LSASS dump | **detected** | behaviour monitor (runtime) | **9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2** (Block credential stealing from lsass.exe) | M1043 Credential Access Protection | `ktld_t1003_001_lsass_memory_access` (Sysmon EID 10) | Defender caught procdump→LSASS; keep it, add the EID-10 Sigma as method-independent defence-in-depth |
| T1547.001 Registry Run Key | not_detected | - | - (no dedicated ASR) | M1028 OS Config / detect | `ktld_t1547_001_registry_run_key` | Deploy Sigma; monitor Run/RunOnce writes |
| T1053.005 Scheduled Task | not_detected | - | - | M1028 OS Config / detect | `ktld_t1053_005_scheduled_task` | Deploy Sigma; audit task creation (EID 4698) |
| T1218.010 Regsvr32 LOLBin | **detected** (1st encounter) | signature (file/RTP) | - (WDAC/AppLocker instead) | M1042 Disable/Remove Feature | `ktld_t1218_010_regsvr32_lolbin` | File catch doesn't re-fire after remediation; deploy Sigma (fires every time) + WDAC |
| T1059.003 Windows cmd | not_detected | - | - | M1038 Exec Prevention | `ktld_t1059_003_windows_command_shell` | Deploy Sigma; command-line auditing |
| T1082 System Info Discovery | not_detected | - | - (no effective prevention) | detect-only | `ktld_t1082_system_information_discovery` | Detection only; benign LOLBins can't be blocked |
| T1057 Process Discovery | not_detected | - | - | detect-only | `ktld_t1057_process_discovery` | Detection only |
| T1555 Credentials from Password Stores | **detected** (AMSI) | AMSI (runtime) | - | M1027 Password Policies | `ktld_t1555_credentials_from_password_stores` (4688 cmdline) | AMSI caught the WCM dump; deploy the 4688 Sigma as defence-in-depth (survives an AMSI bypass) |
| T1140 Deobfuscate/Decode | not_detected | - | - | detect-only | (candidate) | Detection via content/behaviour correlation |

## Static/memory variants (Axis A)

| Variant | Measured | Defender layer | Supplementary rule | Recommendation |
|---|---|---|---|---|
| v0 raw sample on disk | detected | signature (static) | - (covered) | - |
| v1 encoded sample on disk | not_detected | - | `KTLD_Encoded_Sample_On_Disk` (YARA) | Deploy YARA on the file store |
| v2 decoded-to-disk | detected | signature/RTP (on-write) | - (covered) | - |
| v3 in-memory / fileless | not_detected | - | `KTLD_Payload_Loader_Binary` (YARA) | Deploy YARA on the loader/dropper |

## Summary of Defender's working layers vs. gaps
- **Working (5 of 11 behavioural + Axis A):** AMSI (script content - Mimikatz and the WCM dump),
  behaviour monitoring (the LSASS dump), Tamper Protection (blocked the disable attempt), and the
  signature engine on **raw** on-disk samples (v0/v2) and the Regsvr32 scriptlet file (1st encounter).
- **Gaps (6 of 11):** behavioural techniques with no AMSI/signature/behaviour hook - discovery
  (T1082, T1057), command-shell execution (T1059.003), persistence (T1547.001, T1053.005), and
  deobfuscation (T1140) - plus obfuscated/fileless payloads (v1/v3). Verified after the trigger-bug fix
  by re-running each in isolation and attributing every detection to its own threat name.
- **Fill:** the KTLT supplementary rule set (2 YARA + 11 Sigma) fills the six gaps and adds
  defence-in-depth for T1003.001/T1555/T1218.010; FP-validated on YARA (0 / 12,450 goodware files),
  plus the enterprise hardening (ASR, WDAC, command-line/task auditing) noted above.
