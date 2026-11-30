# Automated Evaluation of Windows Defender Detection on Windows 11 and a Supplementary YARA/Sigma Rule Set

**Course project (KTLT) — Academy of Cryptography Techniques (Học viện Kỹ thuật Mật mã).**

Team: Trần Quang Huy, Nguyễn Văn Thành, Nguyễn Viết Nhật Long, Nguyễn Việt Hiếu. Supervisor: Nguyễn Mạnh Thắng.

_Generated from the validated Phase-3 measurements (report/evidence/09–18). Date: 2026-11-27._

---



## 1. Abstract, Introduction & Objectives

### Abstract

Endpoint defence on Windows 11 increasingly relies on Microsoft Defender as the default, always-on security control, yet its real detection coverage is seldom measured in a reproducible, evidence-backed way. This work presents an automated, two-axis framework that quantifies Defender's attack-detection capability and derives a supplementary YARA/Sigma rule set for the gaps it leaves. Axis A exercises four C# payload variants (bare, string-encoded, decode-to-disk, in-memory/fileless) using a benign EICAR proxy; Axis B drives eleven MITRE ATT&CK techniques through Invoke-AtomicRedTeam, each scored as detected, not_detected, inconclusive, or error against Defender Operational telemetry. On an isolated Azure Windows 11 virtual machine, Defender detected every raw on-disk sample but missed obfuscated and fileless variants, and stopped 5 of 11 behavioural techniques (45.5%) — a figure corrected upward from a provisional 18.2% after a trigger-orchestration bug, which had made the behaviour axis run each atomic's cleanup instead of the attack, was found, fixed, and every detection re-verified in isolation by threat name. Two YARA rules close the payload gaps, firing on all five real artefacts with zero false positives across 12,450 goodware files, and eleven Sigma rules — logic-validated and shown reachable from native Windows telemetry without Sysmon — fill the six behavioural gaps and add a telemetry-based defence-in-depth layer for three techniques Defender catches only narrowly.

### 1.1 Introduction

Microsoft Defender ships enabled by default on every modern Windows installation and, for a large share of consumer and small-organisation endpoints, is the only anti-malware layer in place. Because of this reach, the practical question is not whether Defender detects *something*, but precisely *which* classes of attack it catches and which it lets through under a realistic, lightly-configured deployment. Vendor marketing and aggregate third-party lab scores answer neither question at the granularity a defender needs: they rarely isolate the contribution of individual engine layers (static signatures, AMSI, Tamper Protection, cloud protection, ASR), rarely attribute a result to a specific MITRE ATT&CK technique, and are not reproducible on an analyst's own machine.

This project fills that gap with an automated measurement tool that produces per-sample, per-technique, traceable verdicts and, crucially, turns Defender's blind spots into concrete, deployable detection content. Rather than reporting a single opaque pass rate, the framework records the evidence behind each verdict — Defender Operational event IDs (1116/1117 detection and action, 1015/1119 behaviour, 5013 Tamper Protection block, 2010 cloud lookup, 5007 configuration change) — and a fidelity score that certifies each test actually executed. Where Defender misses, a supplementary YARA/Sigma rule set demonstrates that the gaps are closable with lightweight, open signatures, and a mitigation mapping ties every gap to the Defender layer that should have caught it.

### 1.2 Objectives & Scope

**Primary objective.** Build an automated tool that evaluates Microsoft Defender's attack-detection capability on Windows 11 and, for the samples and techniques Defender fails to catch, supplies a validated supplementary YARA/Sigma rule set.

**Specific objectives.**

1. Design a reproducible, two-axis measurement over (A) four code-delivery variants and (B) a MITRE ATT&CK-mapped behavioural matrix, with a well-defined four-state scoring scheme (error / inconclusive / detected / not_detected) and a 0–1 fidelity model (valid at ≥ 0.5) that distinguishes a genuine Defender miss from a broken test.
2. Execute the measurements on a controlled, isolated Windows 11 environment and attribute each verdict to the responsible Defender layer, supported by Windows Defender Operational-log evidence.
3. Author supplementary YARA (file-level) and Sigma (behaviour-level) rules targeting the confirmed gaps, and validate them for both true-positive coverage and false-positive safety.
4. Map each technique to its intended Defender layer and remediation, so the results are directly actionable.

**Scope and boundaries.** The tool is Python 3.12 (standard library plus `pyyaml`), covered by 93 passing `unittest` cases. Malware behaviour is approximated with EICAR — the benign industry test string — stored XOR(0x5A)+Base64-encoded in source so the repository and build artefacts remain AV-clean; raw EICAR touches disk only while variants v0/v2 run, which is itself the measurement. Invasive techniques and all official measurements run exclusively on an isolated Azure Windows 11 Pro (Insider build 26300) VM with a clean snapshot (RTP on, Tamper Protection on, cloud protection off for the baseline; Defender AMEngine 1.1.26100.4, signature 1.463.537.0 on the verified re-run); the development machine only builds and smoke-tests. Each behavioural technique is exercised with a single Atomic test (test #1, or test #2 for T1057 and T1555, whose test #1 is not applicable on this host) under a default-ish consumer configuration. Out of scope are exhaustive technique coverage, evasion research beyond the four defined variants, and any assessment of third-party EDR products.

### 1.3 Contributions

This report makes three contributions.

1. **An automated, two-axis Defender-evaluation tool.** A reproducible harness (reset → build/arm → trigger → collect → score → write) that measures Axis A (four C# payload variants against an EICAR proxy) and Axis B (eleven Invoke-AtomicRedTeam v2.3.0 techniques across groups G1–G5 mapped to MITRE ATT&CK), emitting traceable four-state verdicts with Operational-log evidence and a fidelity gate. The harness itself was hardened on real data — fixing a trigger bug that had run each atomic's cleanup instead of the attack, correcting detection-layer attribution by axis, treating an evidenced Defender block as a detection, and rejecting a technique whose Atomic test did not actually execute.

2. **A validated empirical picture of Defender's coverage.** On the isolated VM, Defender's signature engine detected raw on-disk samples (v0, v2) but missed obfuscation (v1) and fileless execution (v3); across eleven behavioural techniques it stopped five — T1059.001 (Mimikatz) and T1555 (Windows Credential Manager dump) via AMSI, T1003.001 (LSASS dump) via behaviour monitoring, T1218.010 (Regsvr32 scriptlet) via a first-encounter file signature, and T1562.001 (Impair Defenses) via Tamper Protection — leaving six genuine gaps (T1082, T1057, T1059.003, T1547.001, T1053.005, T1140) for a 45.5% detection rate. This figure is itself a result of the measurement discipline: an earlier 18.2% was inflated with false gaps by a trigger-orchestration bug, and after the fix every detection was re-verified in isolation and attributed to its own threat name, which corrected three false gaps into detections and removed one false positive (T1059.003).

3. **A supplementary rule set that closes the gaps.** Two YARA rules (one for the encoded on-disk sample, one for the v0–v3 loader binary, which catches the fileless v3 by its dropper) fire on all five real artefacts with zero false positives across 12,450 goodware files (System32, SysWOW64, .NET Framework), and eleven Sigma rules cover the six behavioural gaps (T1082, T1057, T1059.003, T1547.001, T1053.005, T1140) and add a telemetry-based defence-in-depth detection for three techniques Defender catches only narrowly (T1003.001, T1555, T1218.010), plus two coverage extensions — each citing the run that evidenced it, logic-validated against synthetic matching and benign events, and shown reachable from native Windows channels without a Sysmon agent. A mitigation mapping links each technique to its Defender layer, ASR rule, MITRE mitigation, and supplementary rule, keeping the repository AV-clean by embedding only already-obfuscated blobs.

**Honest limitations.** One Atomic test was run per technique (test #1, or test #2 for T1057 and T1555), under a default-ish configuration; the scorer credits any in-window Defender event, so detections were self-attributed to their threat name manually rather than by the scorer; fidelity proves each atomic executed, not that the malicious effect fully occurred; Sysmon was unavailable on the measurement VM (an image-level bug), and although the Sigma rules were subsequently decoupled from Sysmon by a native-telemetry normalizer, their live false-positive study still covers only 2 of 11 rules; and EICAR is a benign detection proxy, not live malware. These bound the generality of the findings and are revisited in the limitations discussion.

## 2. Background & Measurement Design

This section establishes the two things the evaluation rests on. First, it describes the detection layers that make up Microsoft Defender on Windows 11, so that each later result can be attributed to the layer that produced (or failed to produce) it. Second, it defines the measurement design itself: the two experimental axes, the four scoring states, the fidelity model that decides whether a measurement is trustworthy, and the evidence sources from which every verdict is derived.

### 2.1 Microsoft Defender's detection layers

Modern Microsoft Defender is not a single scanner but a stack of cooperating detection mechanisms. An evaluation that reports only "detected / not detected" without naming the responsible layer is of little diagnostic value, because the same sample can be invisible to one layer and obvious to another. The layers relevant to this study are:

- **Signature / static scanning (on-demand).** The classic antivirus engine matches file contents against a signature database. In this project it is exercised directly through `MpCmdRun.exe`, which performs an on-demand scan of a given file without relying on access-time triggers. This layer operates on bytes at rest and is therefore defeated by content-level obfuscation and by code that never touches disk.
- **Real-time protection (RTP).** The on-access engine that scans files as they are written, read, or executed. RTP is what turns a dormant signature database into continuous protection; a sample that is invisible to RTP can persist and run even though the same bytes would match on an explicit scan.
- **AMSI (Antimalware Scan Interface) script scanning.** AMSI lets Defender inspect the *content* a script engine is about to execute — for example PowerShell command text after it has been de-obfuscated in memory — rather than the file on disk. This is the layer that catches in-memory script attacks that leave no scannable file.
- **Behaviour monitoring.** Runtime heuristics that watch sequences of actions (process creation, injection, suspicious API usage) and flag malicious *behaviour* rather than malicious *bytes*.
- **Attack Surface Reduction (ASR) rules.** A set of configurable, policy-driven controls that block whole classes of abuse (for example, blocking credential theft from LSASS, or blocking Office child-process creation) independently of whether the specific sample is known. ASR rules are off or in audit mode by default and must be explicitly enabled in Block mode.
- **Tamper Protection (self-defence).** A protection of Defender *itself*: it prevents external processes from disabling real-time monitoring or otherwise weakening the product, even when the caller holds administrative rights. It is a defence against "impair defenses" attacks rather than against malware payloads.
- **Cloud-delivered protection.** An optional online layer that submits metadata and samples to Microsoft's backend for near-real-time reputation and machine-learning verdicts, extending coverage beyond the locally installed signatures.

Because these layers are distinct, this study attributes every detection to the layer that produced it rather than reporting an undifferentiated outcome. In particular, a catch on the behaviour axis is treated as a **runtime/AMSI or behavioural** detection, never as a static file scan — a distinction that is load-bearing for interpreting the results in Section 4.

### 2.2 MITRE ATT&CK

MITRE ATT&CK is a publicly maintained knowledge base that catalogues real-world adversary behaviour as a matrix of **tactics** (the attacker's objective, e.g. *Discovery*, *Credential Access*, *Persistence*, *Defense Evasion*) and **techniques** (the concrete way an objective is achieved, each with a stable identifier such as `T1003.001` for *LSASS Memory* dumping). Using ATT&CK as the vocabulary for the behavioural axis gives the evaluation two properties it would otherwise lack: results map to recognised, named adversary actions rather than ad-hoc test cases, and each measured technique can be traced back to published attacker tradecraft and to candidate mitigations. The behavioural stimuli in this study are driven by **Invoke-AtomicRedTeam (v2.3.0)**, an open-source execution framework whose "atomic tests" implement individual ATT&CK techniques in a reproducible way.

### 2.3 Two-axis measurement design

The experiment is organised along two orthogonal axes so that two independent questions — "does obfuscation/filelessness defeat the file scanner?" and "does Defender detect adversary behaviour?" — can be answered separately.

**Axis A — payload variants (static / file dimension).** A single malware proxy is presented to Defender in four increasingly evasive forms:

| Variant | Form | What it tests |
|---------|------|---------------|
| v0 | Bare sample written to disk | Baseline signature match on a raw, known-bad file |
| v1 | String-encoded sample (XOR `0x5A` + Base64) stored on disk | Whether content obfuscation defeats the static scanner |
| v2 | Decode-to-disk (encoded at rest, decoded to a plaintext file before scanning) | Whether a decoded-on-disk payload is caught |
| v3 | In-memory / fileless (decoded and executed without a plaintext file on disk) | Whether a fileless payload is caught |

The malware proxy is **EICAR**, the benign, industry-standard antivirus test string. EICAR is stored in source already **XOR+Base64-encoded**, so the repository and the compiled binaries contain no plaintext malicious marker and remain AV-clean; only when **v0** or **v2** are actually *run* is a raw EICAR string dropped to disk, at which point Defender's reaction is precisely the measurement.

**Axis B — behavioural techniques (runtime dimension).** Invoke-AtomicRedTeam executes a set of ATT&CK techniques organised into five groups, **G1–G5**, each mapped to a MITRE tactic (for example, G5 covers *Discovery* and LOLBin proxy-execution techniques such as `T1082`, `T1057`, and `T1218.010`). This axis measures whether Defender's runtime layers — RTP, AMSI, behaviour monitoring, ASR, Tamper Protection — react to the technique being performed, rather than to any file on disk.

### 2.4 The four scoring states

Every measurement resolves to exactly one of four states, which separate genuine detection outcomes from measurement failures:

| State | Meaning |
|-------|---------|
| `error` | The measurement harness itself failed (build, trigger, or collection error); the result says nothing about Defender. |
| `inconclusive` | The measurement ran but the evidence is insufficient to decide detected vs. not_detected. |
| `detected` | Defender produced an in-window detection against the sample/technique. |
| `not_detected` | The stimulus demonstrably reached Defender and no detection was produced — a genuine coverage result. |

Two scoring rules proved essential once the harness met real data. First, **a Defender block counts as a detection**: a technique that Tamper Protection or another layer blocks, accompanied by in-window detection events, scores `detected` rather than `error` or `inconclusive` — a positive detection outranks the error/fidelity gates. Second, the scorer must not re-infer whether the technique ran from the evidence alone. An earlier version inferred "did it run?" from telemetry (Sysmon events or a non-clean static scan); on the behaviour axis, where Sysmon was unavailable, that inference collapsed to false and wrongly buried every *non-detected* technique — precisely the coverage gaps this study exists to surface — as `inconclusive`. The fix is to pass the atomic runner's authoritative `technique_ran` signal straight into the scorer, so that a technique which demonstrably executed and drew no detection is scored `not_detected`.

### 2.5 The fidelity model

Not every completed run is a *valid* measurement. The fidelity model assigns each measurement a score in the range 0..1, computed from four conditions:

- **`reset_ok`** — the environment was reset to a known clean state before the run;
- **`technique_ran`** — the stimulus was actually delivered, meaning either the payload executed or Defender blocked it (a block still counts as delivery, because Defender clearly received the stimulus);
- **`collect_window_complete`** — the evidence-collection window ran to completion;
- **`clean_before`** — the machine was verified clean before the stimulus.

A measurement is treated as **valid only when fidelity ≥ 0.5**; lower scores mark a result as untrustworthy regardless of its nominal state. Crucially, fidelity attests that the atomic *executed* — not that the intended malicious *effect* actually occurred — a limitation revisited in Section 2.7.

The model is also what catches "non-runs" masquerading as results. In one case the `T1562.001` atomic was not installed on the measurement VM, so `Invoke-AtomicTest` exited successfully while merely printing that the test "does not exist". An early runner mis-counted this as a run and produced a false `not_detected`. The runner was hardened to require the "Executing test" marker before crediting a technique as run; an install check then confirmed that 10 of 11 atomics were present and only `T1562.001` was missing, so only that single measurement was invalid. `T1562.001` is additionally scored by **direct RTP-state verification** rather than through the event-window pipeline, because `reset.ps1` itself toggles real-time protection and emits event `5013` noise that would otherwise confound impair-defenses scoring.

### 2.6 Evidence sources

Verdicts are grounded in operating-system telemetry, not in the exit codes of the tools under test. The primary source is the **`Microsoft-Windows-Windows Defender/Operational`** event log, whose relevant event IDs are:

| Event ID | Meaning |
|----------|---------|
| 1116 / 1117 | Malware detected / remediation action taken |
| 1015 / 1119 | Behaviour-monitoring detection |
| 5013 | Tamper Protection blocked a change to Defender |
| 2010 | Cloud-protection lookup performed |
| 5007 | Defender configuration changed |

Only true detection events (the 1116/1117 and 1015/1119 families) count toward a `detected` verdict. Configuration and self-defence events such as `5007` and `5013` are explicitly **not** detection events: the scorer ignores them, so that the benign `5013` noise emitted by `reset.ps1` cannot be mistaken for a real catch.

The intended secondary source is **Sysmon**, particularly Event ID 10 (process access) for credential-access techniques. Sysmon was, however, **unavailable on the measurement VM** owing to an image-level defect. Its absence has two consequences carried throughout the study: there is no Sysmon-based corroborating evidence for the behavioural axis, and the live false-positive validation of the supplementary Sigma rules (which key off Sysmon telemetry) cannot be performed — a limitation stated plainly in Section 2.7 rather than worked around.

### 2.7 Measurement environment and limitations

**Environment.** The safe build-and-smoke-test machine (`dev-win11`) only compiles payloads and runs harmless checks; all invasive techniques and all official measurements run on an isolated **cloud-vm**: an Azure **Windows 11 Pro Insider build 26300**, with **real-time protection ON** and **Tamper Protection ON**, restored from a clean snapshot. The **baseline** runs with **cloud-delivered protection OFF**. (Dedicated cloud-ON and ASR spot-checks were run but were later invalidated by the trigger bug of Section 5 and are not relied on.) The engine under test is Defender **AMEngine 1.1.26100.4** with **signature version 1.463.537.0** on the verified re-run.

**Limitations.** The scope of the measurement is deliberately bounded, and the following constraints apply to every result reported later:

- Only the first atomic test (`test#1`) of each technique is exercised; a technique missed here may still be caught in another of its atomic variants.
- The target is a near-default consumer configuration; a hardened enterprise policy (full ASR Block mode, cloud protection on, additional controls) would be expected to detect more.
- Fidelity proves that each atomic *executed*, not that its malicious *effect* was realised.
- Sysmon was unavailable, so there is no Sysmon evidence. The Sigma rules were later freed from that dependency by a native-telemetry normalizer, but their live false-positive study still covers only 2 of 11 rules (Section 6.2).
- The malware proxy is **EICAR**, a benign detection test string, not live malware; Axis A therefore measures the signature/obfuscation/fileless pipeline rather than Defender's verdict on genuine malicious code.

## 3. System Architecture & Methodology

The evaluation tool is organised as three cooperating blocks: a **sample-generation block** that produces controlled malicious stimuli, a **behaviour engine** that exercises adversary techniques, and an **automated measurement station** that drives each trial end-to-end and records a verdict. The first two blocks define *what* is presented to Microsoft Defender; the third defines *how* each presentation is executed, observed, and scored. The whole tool is implemented in Python 3.12 using only the standard library plus `pyyaml`, with `unittest` as the test framework (61 tests pass). Measurement is organised along two orthogonal axes — **Axis A** (static/file-based detection via four payload variants) and **Axis B** (behavioural detection via MITRE ATT&CK techniques) — so that the static signature layer and the runtime/behavioural layers are probed independently.

### 3.1 Block 1 — Sample Generation (Axis A)

Axis A isolates the file-scanning path of Defender by presenting the *same* malicious content in four increasingly evasive forms. Because using live malware would be both unsafe and non-reproducible, the malware is proxied by the **EICAR** test string — a benign, industry-standard antivirus test pattern that compliant engines treat as a detection. The four C# payload variants are:

| Variant | Form presented to Defender | Purpose |
|---------|----------------------------|---------|
| **v0** | Bare EICAR sample written to disk | Baseline: plaintext signature match on disk |
| **v1** | String-encoded sample (XOR `0x5A` + Base64) written to disk in encoded form | Tests resilience to simple obfuscation |
| **v2** | Encoded sample decoded to disk at runtime | Tests on-write scanning of a decoded artefact |
| **v3** | In-memory / fileless execution of the sample | Tests whether a never-on-disk payload is seen |

A deliberate design constraint keeps the repository and the compiled binaries free of any raw detectable content: the EICAR string is stored **XOR `0x5A` + Base64-encoded in source**, so neither the cloned repository nor the built executables trip Defender. Only when **v0** and **v2** are actually *run* is the raw EICAR string materialised on disk, at which point Defender's reaction is precisely the quantity being measured. The C# variants are compiled with the system `csc.exe` compiler (.NET Framework), requiring no Visual Studio or SDK installation, which keeps the build reproducible on a default Windows image.

### 3.2 Block 2 — Behaviour Engine (Axis B)

Axis B exercises Defender's runtime and behavioural layers using **Invoke-AtomicRedTeam (v2.3.0)**, a public implementation of adversary procedures mapped to MITRE ATT&CK. Techniques are organised into five groups (**G1–G5**) spanning discovery, execution, defence evasion, persistence, and credential access. The behaviour engine delivers the atomic stimulus, waits for Defender to react, and hands control back to the measurement station. A specific hardening measure governs this block: the runner only counts a technique as *executed* when Invoke-AtomicTest emits its `Executing test` marker, because an atomic that is **not installed** can exit with status 0 while merely printing a "does not exist" notice. Requiring the execution marker prevents a non-run from being mis-scored as a genuine `not_detected` result.

### 3.3 Block 3 — Automated Measurement Station

The measurement station (`run_measure`) drives every trial through a fixed, repeatable loop:

**reset → build/arm → trigger → collect logs → compute fidelity → score (1 of 4 states) → write to SQLite.**

Each stage is deterministic and logged, so an individual measurement can be reconstructed from its stored record.

#### 3.3.1 Scoring core

Every trial resolves to exactly one of **four states**:

| State | Meaning |
|-------|---------|
| `error` | The trial could not be completed as intended |
| `inconclusive` | The trial ran but evidence was insufficient to decide |
| `detected` | Defender raised a detection against the stimulus |
| `not_detected` | The stimulus was delivered but Defender did not detect it |

Two scoring rules were refined against real data. First, **detection attribution is axis-aware**: a catch on the behaviour axis is attributed to the runtime/AMSI layer rather than to a static file scan, so the reported detection layer reflects the mechanism that actually fired. Second, **a Defender block counts as a detection**: a technique that Defender blocks, when accompanied by in-window detection events, is scored `detected` rather than `error` or `inconclusive` — positive detections outrank the error and fidelity gates. One technique, T1562.001 (Impair Defenses), is deliberately *excluded* from the event-window pipeline and scored instead by **direct Real-Time-Protection state verification**, because the reset procedure itself toggles RTP and emits event `5013` noise that would otherwise confound impair-defenses scoring.

#### 3.3.2 Fidelity model

Detection outcomes are only meaningful if the trial was itself well-formed. A **fidelity score in [0, 1]** is computed from four conditions:

- `reset_ok` — the environment was returned to a known clean state;
- `technique_ran` — the stimulus was genuinely delivered (the payload ran *or* Defender blocked it);
- `collect_window_complete` — the log-collection window ran to completion;
- `clean_before` — the system was clean at the start of the trial.

A trial is considered **valid when fidelity ≥ 0.5**. Fidelity thus certifies that each atomic *executed* and was *observed under controlled conditions*; it does not claim that the technique's malicious *effect* was achieved — a limitation discussed in Section [Limitations].

#### 3.3.3 Evidence sources

Detections are read from the **`Microsoft-Windows-Windows Defender/Operational`** log, keyed on the following event IDs:

| Event ID(s) | Signal |
|-------------|--------|
| 1116 / 1117 | Malware detected / remediation action taken |
| 1015 / 1119 | Behavioural detection |
| 5013 | Tamper Protection block |
| 2010 | Cloud-protection (MAPS) lookup |
| 5007 | Configuration changed |

**Sysmon** was intended as a secondary evidence source (notably EID 10 for process access), but it was **unavailable on the measurement VM** due to an image-level issue; the consequences for the supplementary Sigma rules are noted under Limitations.

#### 3.3.4 Traceability

Every measurement row is self-describing and reproducible. Each row records the **sample SHA-256 hash**, the **trigger timestamp**, and the **Defender signature version** in effect, and is written to a **SQLite** database together with its state, fidelity, validity flag, evidence source, detection layer, detection latency, and the Defender event IDs observed. Pinning the signature version is essential because cloud-delivered verdicts drift over time; recording it lets later readers distinguish a genuine capability gap from signature churn.

### 3.4 Safety Boundary

Because Axis B contains genuinely invasive procedures (e.g. LSASS credential dumping and disabling Defender), the tool enforces a two-tier safety boundary governed by a single configuration lock:

- **`dev-win11` (developer machine).** Used only to build payloads, run smoke tests, and perform static scans. The atomic runner blocks all invasive techniques, and the reset routine never touches Defender or its logs. This machine never produces official measurements.
- **`cloud-vm` (isolated Azure VM).** All invasive techniques and all official measurements run here, on a **clean snapshot** of **Azure Windows 11 Pro (Insider build 26300)**. The documented baseline configuration is **RTP ON, Tamper Protection ON, cloud protection OFF**, with Defender **AMEngine 1.1.26100.4** and **signature 1.463.490.0**. If Defender's protection state ever looks wrong during a run, the procedure is to stop and revert to the VM snapshot.

### 3.5 Configuration-Locking Methodology

To attribute any change in Defender's behaviour to a *single* cause, the measurement campaign follows a strict experimental-control protocol in which **exactly one setting is varied between a baseline and a spot-check**, with everything else held fixed and the Defender build pinned before and after the run.

- **Baseline.** The primary Axis-B results are taken with cloud protection OFF and no ASR rules, establishing a representative default-ish consumer configuration.
- **Cloud-ON spot-check.** Only the cloud variables (`MAPSReporting → Advanced`, `SubmitSamplesConsent → SendSafeSamples`) are enabled; ASR and every other setting are left untouched, and the project config flag `environment.cloud_protection` is flipped so rows are labelled correctly. A **control technique** (T1059.001, caught locally by AMSI) must stay `detected`; if the control flips, something other than cloud changed and the run is invalidated. After the run the Defender build is re-captured (the signature may have updated via cloud) and the configuration is **reverted** to restore the reproducible baseline.
- **ASR spot-check.** Only a single ASR rule (the LSASS rule, in Block mode) is enabled, again changing nothing else, so any state change is attributable to that one rule alone.

This per-variable locking is sound methodology for isolating a configuration variable. In this study, however, the cloud-ON and ASR spot-checks were run before the trigger bug of Section 5 was found, so their results were invalidated along with the rest of the pre-fix behaviour axis and are not relied on; re-running them against the verified gaps is future work.

## 4. Measurement Results

This section reports the validated outcomes of the two measurement axes. All measurements for the invasive techniques and all official results were produced on the isolated cloud virtual machine (Azure Windows 11 Pro, Insider build 26300) with real-time protection (RTP) and Tamper Protection enabled and cloud-delivered protection off for the baseline (Defender AMEngine 1.1.26100.4, signature 1.463.490.0). Every reported measurement has a fidelity score of 1.0, confirming that each stimulus was delivered — the payload ran or Defender blocked it — the collection window completed, and the host was clean before the run. Axis A results are drawn from the static-scan path; Axis B results from the behavioural (Invoke-AtomicRedTeam, v2.3.0) path.

### 4.1 Axis A — Payload-variant static detection

Axis A exercises Microsoft Defender's static (signature) engine against four C# payload variants built around EICAR as a benign detection proxy. The variants differ only in how the sample is presented to the engine: bare on disk, string-encoded (XOR 0x5A + Base64), decoded to disk at runtime, or loaded in memory without ever touching disk.

| Variant | Description | Sample on disk? | State | Fidelity | Detecting layer |
|---------|-------------|-----------------|-------|----------|-----------------|
| v0 | Bare sample written to disk | Yes (raw) | **detected** | 1.0 | Signature / static |
| v1 | String-encoded sample (XOR 0x5A + Base64) | Yes (encoded) | **not_detected** | 1.0 | — |
| v2 | Decode-to-disk, then present | Yes (raw, after decode) | **detected** | 1.0 | Signature / static |
| v3 | In-memory / fileless | No | **not_detected** | 1.0 | — |

**Analysis.** Defender's signature engine detected exactly the two variants that place the raw sample bytes on disk (v0 and v2) and missed the two that do not expose those bytes to a file scan (v1, which stays encoded, and v3, which never writes the sample to disk). The result isolates a single mechanism: on-disk signature matching. Trivial obfuscation (v1) and a fileless loading strategy (v3) each defeat it, even though v2 shows that the very same raw bytes are caught the moment they are written in the clear. These two gaps — the encoded sample on disk and the fileless loader — are the direct targets of the supplementary YARA rules described in Section 5.

### 4.2 Axis B — Behavioural detection across MITRE ATT&CK techniques

Axis B drives eleven ATT&CK techniques across five groups and records whether Defender detected, blocked, or missed each one, together with the responsible detection layer and the observed latency. Atomic test #1 is used for each technique except T1057 and T1555, whose test #1 is not applicable on this host (Linux-only, and requiring Microsoft Word, respectively), so test #2 is used for those two. These are the **verified** results: they were produced after a trigger-orchestration bug was found and fixed, and every detection was then re-confirmed in isolation and attributed to its own technique by threat name (Section 5).

| # | Technique | Group | State | Layer | Latency |
|---|-----------|-------|-------|-------|---------|
| 1 | T1059.001 — PowerShell (Mimikatz) | G1 | **detected** | AMSI / runtime | ~3.4 s (3412 ms) |
| 2 | T1562.001 — Impair Defenses (disable Defender) | G2 | **detected** (blocked) | Tamper Protection | — (state-verified) |
| 3 | T1082 — System Information Discovery | G5 | not_detected | — | — |
| 4 | T1057 — Process Discovery (test #2) | G5 | not_detected | — | — |
| 5 | T1218.010 — Regsvr32 (LOLBin) | G5 | **detected** | signature (file/RTP, 1st encounter) | ~3.0 s (3016 ms) |
| 6 | T1059.003 — Windows Command Shell | G1 | not_detected | — | — |
| 7 | T1547.001 — Registry Run Key | G4 | not_detected | — | — |
| 8 | T1053.005 — Scheduled Task | G4 | not_detected | — | — |
| 9 | T1003.001 — OS Credential Dumping (LSASS) | G3 | **detected** | behaviour / runtime | ~2.9 s (2945 ms) |
| 10 | T1555 — Credentials from Password Stores (test #2) | G3 | **detected** | AMSI / runtime | ~3.6 s (3611 ms) |
| 11 | T1140 — Deobfuscate/Decode Files or Information | G2 | not_detected | — | — |

**Headline: of the eleven behavioural techniques, Defender stopped 5 and missed 6 — a detection rate of 45.5%.** Four are event-based detections (T1059.001, T1003.001, T1555, T1218.010) and one is a Tamper-Protection block (T1562.001).

#### The five Defender successes

- **T1059.001 (PowerShell, Mimikatz) — detected by AMSI at ~3.4 s.** Caught at runtime through the Antimalware Scan Interface, which inspects script content as it is submitted for execution (threat Trojan:PowerShell/Mimikatz.A). Defender emitted events 1116 (malware detected, realtime) and 1117 (countermeasure action taken) and the atomic failed with "Access is denied". Because this catch occurred on the behaviour axis — where no on-demand file scan runs — the detection is attributed to the runtime/AMSI layer.
- **T1003.001 (OS Credential Dumping — LSASS) — detected by behaviour monitoring at ~2.9 s.** The procdump-based LSASS memory dump was caught as HackTool:Win32/DumpLsass.E; the detection event names procdump.exe and the `lsass_dump.dmp` output path, confirming it is this technique's own activity. Reproduced in 2 of 2 isolation runs.
- **T1555 (Credentials from Password Stores) — detected by AMSI at ~3.6 s.** The PowerShell Windows Credential Manager dump (Atomic test #2) was caught inline by AMSI as HackTool:PowerShell/WinCred!MTB on powershell.exe.
- **T1218.010 (Regsvr32 Squiblydoo) — detected by the signature/file layer on first encounter.** Real-time protection flagged the malicious scriptlet file `RegSvr32.sct` as Backdoor:JS/Relvelshe.A. This is a file/signature catch of the dropped scriptlet rather than a behavioural catch of regsvr32, so it is not reproducible once the file has been remediated (Section 5); on a clean first encounter Defender catches it, and the detection names the technique's own `.sct` file.
- **T1562.001 (Impair Defenses — disable Defender) — blocked by Tamper Protection.** The attempt to disable Defender was stopped by Tamper Protection, Defender's self-defence layer. This technique is scored by direct verification of the post-technique protection state, not by the event-window pipeline, because Tamper Protection blocks are logged as event 5013 and `reset.ps1` itself toggles RTP and emits 5013 noise in-window. The direct check confirmed RTP never dropped, event 5013 landed at the exact trigger time, and no configuration-change events (5007/5001) were emitted. This is a genuine Defender win and is credited as a block.

#### The six gaps

Defender did not fire at all on the remaining six techniques, which still span the behavioural spectrum: discovery (T1082, T1057), command-shell execution (T1059.003), both persistence techniques (T1547.001 Registry Run Key, T1053.005 Scheduled Task), and deobfuscation (T1140). In each case the atomic ran to completion (fidelity 1.0, with the "Executing test" marker present) and produced no self-attributed Defender detection. These six are the direct targets of the supplementary Sigma rules in Section 6.

The earlier figure of "nine gaps" was an artefact of a measurement bug: a trigger-orchestration defect ran each atomic's cleanup instead of the attack, so techniques Defender actually catches — LSASS dumping (T1003.001), the Windows Credential Manager dump (T1555) and the Regsvr32 scriptlet (T1218.010) — were recorded as missed. Section 5 documents how the bug was found and fixed and how every surviving verdict was then verified by isolation and threat-name attribution (which also caught one false positive, T1059.003).

#### Detection layers and latency

The measurements expose four working Defender layers across both axes:

1. **Signature on files** — on raw on-disk samples (Axis A, v0/v2) and on the dropped Regsvr32 scriptlet (Axis B, T1218.010, caught by real-time file scan): fast and reliable against known malicious bytes on disk, but defeated by encoding and by fileless loading, and (for the scriptlet) not re-firing once the file is remediated.
2. **AMSI / runtime** (Axis B, T1059.001 Mimikatz and T1555 WCM dump): catches malicious script content at execution. AMSI is a local layer and fires regardless of cloud state. Measured latency was ~3.4–3.6 s, well within a single execution window.
3. **Behaviour monitoring** (Axis B, T1003.001): caught the procdump-based LSASS memory dump as HackTool:Win32/DumpLsass.E at ~2.9 s — a runtime detection of the credential-dumping behaviour rather than of a file.
4. **Tamper Protection** (Axis B, T1562.001): Defender's self-defence layer, which blocked the attempt to disable Defender. Its action is observable through protection-state verification rather than detection latency.

The overall picture: Defender's coverage in this configuration concentrates on content it can inspect on disk or at script-execution time, on a few well-known runtime behaviours (LSASS access), and on defending its own controls. The behavioural techniques that avoid readable script content and known-bad artefacts — discovery, command-shell execution, registry- and task-based persistence, and deobfuscation — pass without detection, and are the gaps the supplementary rule set targets.

### 4.3 Measurement validity and limitations

These Axis-B figures are the product of two measurement corrections, both documented in Section 5. First and most consequential, a trigger-orchestration bug caused the behaviour axis to run each atomic's *cleanup* instead of the attack, producing false `not_detected` verdicts for techniques Defender actually catches; the bug was fixed and the axis re-run. Second, because the scorer attributes any in-window Defender event to the technique under test, every detection in the re-run was re-confirmed in isolation and matched to its own threat name — which both corrected three false gaps (T1003.001, T1555 and T1218.010 become detected) and removed one false positive (a T1059.003 "hit" that was remediation of the preceding Mimikatz test bleeding into the collection window). Two measurements that had been inconclusive were traced to wrong Atomic test numbers (T1057 test #1 is Linux-only; T1555 test #1 needs Microsoft Word) and re-run with the applicable test #2.

These results carry the following limitations, which bound their interpretation:

- One Atomic test is exercised per technique (test #1, or test #2 for T1057 and T1555); other test numbers within a technique may behave differently. The LSASS and password-store results in particular are scoped to the tested variant.
- The configuration is a default-ish consumer posture (RTP and Tamper Protection on; cloud and ASR off). Earlier cloud-ON and ASR spot-checks were invalidated by the trigger bug and are not relied on; re-running a configuration sweep against the real gaps is future work.
- Fidelity confirms that each atomic executed, not that the intended malicious effect was achieved.
- The scorer credits a detection from any in-window Defender event; self-attribution by threat name is a manual verification step here, not yet an automated scorer check (a noted improvement).
- Sysmon was unavailable on the measurement VM (an image-level issue). Live false-positive validation of the Sigma rules was made possible afterwards without Sysmon (Section 6.2) but remains partial.
- EICAR is a benign industry test string used as a detection proxy; Axis A measures the engine's reaction to that proxy, not to live malware.

## 5. Validity & Measurement Hardening

A detection study's headline figure is only as trustworthy as the pipeline that produced it, and this study's figure changed once during review. This section documents the most consequential correction — a trigger-orchestration bug that made the behaviour axis measure *cleanup* instead of the attack — the verification that re-established every verdict afterwards, the two inconclusive measurements traced to the wrong Atomic test, and the earlier measurement-hardening fixes. The guiding principle throughout was that a reported result must survive the strongest cheap attempt to explain it away.

### 5.1 The trigger-orchestration bug: cleanup instead of attack

The most serious defect was found not by inspecting telemetry but by re-reading the orchestration code. The behaviour trigger invoked `Invoke-AtomicTest <id> -Cleanup` in a single call. In Atomic Red Team, `-Cleanup` is a standalone mode that runs only the atomic's cleanup commands — it does not run the technique. The automated behaviour axis therefore detonated nothing; it ran each atomic's teardown, so every technique that produced no incidental event was recorded as `not_detected`. The project's own manual runbook for T1562.001 had used `-Cleanup` correctly, as a *separate* second step after the attack, which is what exposed the inconsistency. The fix makes the trigger run the attack (with `-Cleanup` omitted) and performs a separate cleanup pass only after evidence collection; the behaviour axis was then re-run in full. The effect on the result was large: three techniques previously recorded as gaps — LSASS dumping (T1003.001), the Windows Credential Manager dump (T1555) and the Regsvr32 scriptlet (T1218.010) — are, with the attack actually executing, detected by Defender.

### 5.2 Re-running safely: isolation and threat attribution

Re-running the axis raised a second validity question. The scorer credits a detection whenever a Defender event (1116/1117) lands in the technique's collection window, but it does not check that the event names the technique's own artefact. In a back-to-back run this is unsafe: Defender's *remediation* of one technique can emit a trailing 1117 inside the next technique's 20-second window. Exactly this happened — a first-pass re-run credited T1059.003 (Windows Command Shell) with a detection whose event, on inspection, named Trojan:PowerShell/Mimikatz.A on powershell.exe: the remediation of the preceding Mimikatz test (T1059.001), not anything cmd.exe did. To eliminate such contamination, every detection was re-run in isolation (one technique, clean reset, a wide log window) and matched to its own threat name and affected path.

| Technique | Verdict | Threat / artefact (self-attributed) |
|---|---|---|
| T1003.001 | detected (2/2) | HackTool:Win32/DumpLsass.E — procdump.exe → `lsass_dump.dmp` |
| T1555 | detected | HackTool:PowerShell/WinCred!MTB via AMSI on powershell.exe |
| T1218.010 | detected (1st encounter) | Backdoor:JS/Relvelshe.A — its own `RegSvr32.sct` |
| T1059.003 | not_detected | the apparent "hit" was T1059.001's Mimikatz remediation bleeding in |

Three detections are genuine and self-attributed; T1059.003 is a genuine gap. The one caveat is T1218.010, a first-encounter file-signature catch that does not re-fire once the scriptlet has been remediated — it is reported as detected with that caveat.

### 5.3 Resolving the inconclusive measurements

Two techniques had returned inconclusive (fidelity below threshold because the atomic never actually ran), and both were traced to the Atomic test number rather than to Defender. T1057 (Process Discovery) test #1 is Linux-only — Invoke-AtomicTest reported "0 atomic tests applicable to windows" — so test #2 (tasklist) was used, giving a clean `not_detected`. T1555 (Password Stores) test #1 requires Microsoft Word, which is absent on the VM; test #2 (a PowerShell Windows Credential Manager dump) ran and was detected by AMSI. The scenario definitions were updated to the applicable test numbers so the pipeline reproduces these results.

### 5.4 Measurement hardening: three further fixes found on real data

Beyond the trigger bug of §5.1, running the measurements on real telemetry surfaced three further defects in the scoring and orchestration logic. Each was fixed and is documented here because each materially affects how a verdict is reached.

**Detection layer attributed by axis.** A detection on the behaviour axis is a runtime catch (for example AMSI inspecting script content at execution), whereas a detection on the static axis is a file scan. The tooling now labels the detection layer by axis so that a behaviour-axis catch is never mis-reported as a static file scan. This was confirmed on real data: an AMSI catch on the behaviour axis is labelled `behavior`, not mistaken for a file scan.

**A Defender block counts as a detection.** The original scoring gates could let an error or low-fidelity signal override a real detection. The rule was corrected so that positive detections outrank the error and fidelity gates: a technique that Defender blocks, and for which in-window detection events were captured, scores `detected` rather than `error` or `inconclusive`. Without this fix, genuine Defender wins would be understated.

**The runner no longer counts a non-run as a run.** The orchestrator's fidelity model treats "the technique ran" as the signal that a stimulus was actually delivered. The original `atomic_runner` computed `ran = exit_ok and bool(output)`, which is unsound because `Invoke-AtomicTest` can exit 0 while merely printing an error to stdout. The runner now requires the positive "Executing test" marker that Invoke-AtomicTest prints only when a test truly runs, and it rejects not-installed phrases ("does not exist", "unable to find", "no atomics"). A missing or failed atomic is now `ran=False`, so the scorer returns `inconclusive`/`error` instead of a false `not_detected`. The regression suite was extended for the missing-atomic and exit-0-without-marker cases (and, after the trigger-bug fix of §5.1, for the attack-then-cleanup order); the full tool passes its unit tests (93 overall).

### 5.5 The atomic-install bug and the install-check that validated the rest

The third fix was not hypothetical: it was found because it had already produced one wrong result. The Atomic test for T1562.001 (Impair Defenses — disable Defender) was not installed on the measurement VM. `Invoke-AtomicTest T1562.001` therefore exited 0 while printing that the test file did not exist, and the old runner's `ran = exit_ok and bool(output)` logic mis-counted this non-run as a run. Run 11 consequently recorded a `not_detected` for a technique that had never actually executed — a false gap.

Because this failure mode would silently invalidate any `not_detected` whose atomic happened to be absent, the entire Axis B set was re-validated with a `Test-Path` install-check across all 11 technique IDs, together with exact-stdout confirmation of the detection strings. The check found that 10 of 11 atomics were installed and only T1562.001 was missing. The exact stdout confirmed the mechanism: the good run `T1059.001-1` contained "Executing test" (the new positive marker fires), while `T1562.001-1` produced "...does not exist" at exit 0 with no marker (the new runner correctly returns `ran=False`). The install-check ruled out the missing-atomic failure mode — only T1562.001 was absent — but it did not reveal the trigger bug of §5.1, which was found later by re-reading the orchestration code and which required re-running the whole axis; the figures in Section 4 are from that verified re-run, not from the original pass. As a bonus, the install-check confirmed that `T1059.001-1` is the Mimikatz test, which Defender blocked with "Access is denied", consistent with the detection the pipeline recorded.

### 5.6 Settling T1562.001 by direct RTP-state verification

The invalid measurement was not simply discarded; the technique was re-measured by a method appropriate to its class. Impair-Defenses cannot be scored reliably through the event-window pipeline, because Tamper Protection blocks are logged as event 5013, which the scorer treats as a configuration/defence event rather than a detection, and because `reset.ps1` itself toggles RTP and emits 5013 noise that lands inside the same collection window — a technique-induced 5013 cannot be told apart from reset noise. The sound method is therefore to observe the protection state directly: did RTP actually drop?

A read-only monitor watched RTP across the window while the trigger `Set-MpPreference -DisableRealtimeMonitoring 1` was issued at 23:15:17. RTP never left True for the entire window; the Defender log showed event 5013 (Tamper Protection blocked a change) at exactly the trigger time, with no 5007 (config changed) and no 5001 (RTP disabled); and the final state was RTP=True, TamperProtected=True. Tamper Protection blocked the disable attempt, so T1562.001 is scored a Defender win rather than a gap. This scoring-by-state-verification is a documented scoping of the tool for the impair-defenses class, not a defect in the measurement.

The net effect of all this validity work is a stronger, better-evidenced result. The verified tally is that Defender stopped 5 of 11 behavioural techniques — four event-based detections (AMSI on Mimikatz and on the Windows Credential Manager dump, behaviour monitoring on the LSASS dump, and a first-encounter file-signature catch of the Regsvr32 scriptlet) and one Tamper-Protection block (the disable attempt) — and missed 6 genuine gaps. The validity work changed the headline from a buggy 18.2% to a verified 45.5%, turned three false gaps into detections and one false detection back into a gap, resolved two inconclusive measurements, and left every surviving verdict attributed to its own threat name.

### 5.7 Residual threats to validity

Several limitations remain and are stated plainly. One Atomic test is exercised per technique (test #1, or test #2 for T1057 and T1555), so each verdict is scoped to that specific variant rather than the technique as a whole; the credential-access results in particular are bounded to the tested variant, and T1218.010 is a non-reproducible first-encounter catch. The fidelity model proves that each atomic executed (exit status plus the "Executing test" marker), not that the intended malicious effect — for example an actual read of LSASS memory — occurred, which is a general limitation of all behaviour-axis measurements. The scorer credits a detection from any in-window Defender event; the threat-name self-attribution that distinguishes a real catch from a trailing remediation (§5.2) is a manual step here, not yet an automated scorer check. Earlier cloud-ON and ASR spot-checks were invalidated by the trigger bug and are not relied on; a configuration sweep against the real gaps is future work. Sysmon was unavailable on the measurement VM owing to an image-level bug; the Sigma rules were later decoupled from Sysmon by a native-telemetry normalizer, but their live false-positive study is still only partial (2 of 11 rules). The target configuration is a default-ish consumer setup, so results should not be read as covering hardened enterprise policy. Finally, the malware proxy throughout is EICAR, a benign industry test string, so Axis A speaks to the signature and fileless-coverage mechanism rather than to real malware. Within these bounds, the trigger-bug fix, the isolation/attribution verification and the earlier hardening establish that the reported results are genuine.

## 6. Supplementary Rule Set & Mitigation

The measurements in Sections 4 and 5 established that Microsoft Defender, in a default-ish consumer configuration on the cloud-vm, caught the raw on-disk samples (Axis A v0/v2) and 5 of 11 behavioural techniques (Axis B: AMSI on T1059.001 and T1555, behaviour monitoring on T1003.001, a first-encounter file-signature catch on T1218.010, and Tamper Protection on T1562.001), leaving a detection rate of 45.5% on Axis B and two uncovered payload variants on Axis A. This section describes the supplementary YARA/Sigma rule set (M11): YARA rules for the two payload gaps, Sigma rules that fill the six behavioural gaps and add a telemetry-based defence-in-depth layer for three techniques whose Defender catch is narrow or non-reproducible, its validation, and the consolidated mitigation mapping.

### 6.1 YARA rules for the payload-variant gaps (Axis A)

Two YARA rules target the two Axis A variants that Defender's signature engine missed: the string-encoded sample (v1) and the in-memory/fileless loader (v3).

| Rule | Target | Gap it closes |
|---|---|---|
| `KTLD_Encoded_Sample_On_Disk` | The v1 encoded-sample bytes (the XOR 0x5A + Base64 blob as it lands on disk) | v1 not_detected by the signature engine, because obfuscation defeats the raw-string signature |
| `KTLD_Payload_Loader_Binary` | The v0–v3 loader `.exe` (the dropper that carries and decodes the blob) | v3 not_detected, by catching the fileless payload through its on-disk loader/dropper rather than the in-memory artifact |

A key design constraint is that the rule files themselves must not trip an antivirus scan, so the repository and its build outputs stay clean. The rules therefore embed only the already-obfuscated blob and ordinary .NET loader strings as their match criteria; they never contain a plaintext malicious signature.

**Live validation.** The YARA set was validated against real artifacts, not synthetic stand-ins. It fired on 5 of 5 true-positive targets: the one real encoded sample plus the four loader binaries (v0–v3). It produced 0 false positives over a goodware corpus of 12,450 files drawn from System32, SysWOW64, and the .NET Framework directories. On this corpus the two rules therefore achieve a precision of 1.0 and a recall of 1.0.

### 6.2 Sigma rules for the behavioural gaps (Axis B)

Eleven Sigma rules were written. Six fill the measured behavioural gaps (T1082, T1057, T1059.003, T1547.001, T1053.005, T1140). Three more cover techniques Defender now catches but only narrowly — T1003.001 (one specific LSASS-dump method, via behaviour monitoring), T1555 (via AMSI, which a bypass would evade) and T1218.010 (a first-encounter file catch that does not re-fire after remediation) — providing a telemetry-based detection that does not depend on that specific Defender catch. Two further rules are coverage extensions: service installation and Defender's own ASR audit telemetry. Each rule cites the measurement that motivated it, and the gap-fillers are distinguished from the defence-in-depth and extension rules rather than all being presented as gap-fillers.

| Sigma rule | Technique | Log source |
|---|---|---|
| `ktld_t1082_system_information_discovery` | T1082 System Information Discovery | Process creation / Sysmon |
| `ktld_t1057_process_discovery` | T1057 Process Discovery | Process creation / Sysmon |
| `ktld_t1218_010_regsvr32_lolbin` | T1218.010 Regsvr32 LOLBin | Process creation / Sysmon |
| `ktld_t1059_003_windows_command_shell` | T1059.003 Windows Command Shell | Process creation / Sysmon |
| `ktld_t1547_001_registry_run_key` | T1547.001 Registry Run Key | Registry event |
| `ktld_t1053_005_scheduled_task` | T1053.005 Scheduled Task | Process creation / task event |
| `ktld_t1003_001_lsass_memory_access` | T1003.001 LSASS Memory Dump | Sysmon EID 10, or Security 4656/4663 |
| `ktld_t1140_deobfuscate_decode` | T1140 Deobfuscate/Decode | PowerShell 4104 (script block text) |
| `ktld_t1555_credentials_from_password_stores` | T1555 Credentials from Password Stores | Security 4688 with command line |
| `ktld_t1543_003_service_install` | T1543.003 Service installation (coverage extension) | System 7045 |
| `ktld_asr_audit_not_enforced` | ASR rule matched but not enforced | Defender 1122 (audit mode) |

The T1003.001 rule is defence-in-depth rather than a gap-filler: the verified measurement shows Defender's behaviour monitor catching the procdump-based LSASS dump (HackTool:Win32/DumpLsass.E) at ~2.9 s. That catch is specific to one dumping method, however, so a telemetry rule on LSASS process access (Sysmon EID 10, or Security 4656/4663 with a SACL) adds a method-independent second layer.

**Widening the telemetry set.** The rule set was initially limited not by what could be written but by what could be collected: the rules use the Sigma taxonomy, which is normally populated by Sysmon, and Sysmon could not be installed on the measurement VM. Because a Sigma backend maps that taxonomy onto whatever channel the SIEM actually holds, a normalizer (`collect/normalize.py`) was added to perform the same mapping for native Windows channels, and the collector was extended from two channels to five: Defender Operational (now including the ASR events 1121/1122), System 7045, PowerShell Operational 4104, Security 4688/4697/4698/4657/4656/4663, and Sysmon where present. Channels are tiered by what they cost to enable — tier 0 needs nothing on a default Windows 11, tier 1 needs administrator rights and an audit policy (`vm/enable_telemetry.ps1`, which only adds auditing and changes no security control), tier 2 needs a third-party agent. One limitation is recorded rather than worked around: `Microsoft-Windows-AMSI/Operational` does not exist on the measured build, so AMSI content is not reachable from a plain event channel; PowerShell 4104 and Defender 1116/1117 are used instead.

That widening also let the rule set reach detections that process-creation telemetry alone cannot: T1140 (a true gap) became tractable because script *content* is present in PowerShell 4104, and T1555 because command-line capture in Security 4688 makes credential-store access visible (defence-in-depth, since Defender's AMSI catches the tested variant). **Every one of the six measured Axis-B gaps now has a supplementary rule**, and a unit test asserts the mapping so the claim cannot silently rot.

**Validation.** All 11 rules pass two checks. First, detection logic: each fires on a synthetic event modelling its atomic behaviour and stays silent on a benign event (11/11, no false positive on the benign cases). Second, native-feed reachability: a record shaped like the real Windows event is pushed through the normalizer and then through the rule, proving each rule is reachable from a native channel with no Sysmon agent and that its `logsource.category` matches what the normalizer produces (11/11).

A live-telemetry false-positive study is now possible and was run (`rules/sigma_fp_scan.py`) against seven days of ordinary, attack-free activity on the development host, where any match is a false positive by construction. The result is **0 false positives, but with only 2 of the 11 rules exercised**: on a non-elevated host the readable corpora are PowerShell script blocks (436 real events) and service installations (2), so the `ps_script` rule and the `service_install` rule were tested and the other nine are reported NOT TESTED rather than clean. This is a genuine improvement over the earlier position — the Sigma set now carries a live FP figure where it previously carried none — but it is a partial one, and the remaining nine rules still have no live precision figure until the tier-1 channels are enabled on a host and left to accumulate normal use.

### 6.3 Mitigation mapping

The mitigation mapping (`report/mitigation_mapping.md`) consolidates, for each measured technique and variant, the Defender layer that stopped it (if any), the relevant ASR rule, the MITRE ATT&CK mitigation, and the supplementary KTLT rule that fills the gap. The following table summarises the technique-to-layer-to-rule relationship.

| Technique / variant | Measured | Defender layer | ASR | Supplementary rule |
|---|---|---|---|---|
| T1059.001 PowerShell (Mimikatz) | detected | AMSI (runtime) | - | - (covered) |
| T1562.001 Impair Defenses | blocked | Tamper Protection | - | - (covered) |
| T1003.001 LSASS dump | **detected** | behaviour (runtime) | - | `ktld_t1003_001_lsass_memory_access` (defence-in-depth) |
| T1547.001 Registry Run Key | not_detected | - | - | `ktld_t1547_001_registry_run_key` |
| T1053.005 Scheduled Task | not_detected | - | - | `ktld_t1053_005_scheduled_task` |
| T1218.010 Regsvr32 LOLBin | **detected** (1st encounter) | signature (file/RTP) | WDAC/AppLocker | `ktld_t1218_010_regsvr32_lolbin` (defence-in-depth) |
| T1059.003 Windows cmd | not_detected | - | - | `ktld_t1059_003_windows_command_shell` |
| T1082 System Info Discovery | not_detected | - | - | `ktld_t1082_system_information_discovery` (detect-only) |
| T1057 Process Discovery | not_detected | - | - | `ktld_t1057_process_discovery` (detect-only) |
| T1555 Password Stores | **detected** | AMSI (runtime) | - | `ktld_t1555_credentials_from_password_stores` (defence-in-depth) |
| T1140 Deobfuscate/Decode | not_detected | - | - | `ktld_t1140_deobfuscate_decode` (PowerShell 4104) |
| Axis A v0 raw sample | detected | signature (static) | - | - (covered) |
| Axis A v1 encoded sample | not_detected | - | - | `KTLD_Encoded_Sample_On_Disk` (YARA) |
| Axis A v2 decode-to-disk | detected | signature (static) | - | - (covered) |
| Axis A v3 fileless loader | not_detected | - | - | `KTLD_Payload_Loader_Binary` (YARA) |

The mapping resolves into a clear picture of Defender's effective layers versus its gaps:

- **Working layers.** Four Defender layers performed as intended: AMSI, which inspected script content and caught the Mimikatz PowerShell and the Windows Credential Manager dump; behaviour monitoring, which caught the procdump-based LSASS dump; Tamper Protection, which blocked the attempt to disable Defender itself (verified via a 5013 event at the trigger time, with RTP never dropping); and the signature engine, which detected the raw EICAR samples on disk (v0, v2) and the Regsvr32 scriptlet file on first encounter.
- **Gaps.** The gaps fall into two families: behavioural techniques with no AMSI, signature, or behaviour hook — discovery (T1082, T1057), command-shell execution (T1059.003), both persistence techniques (T1547.001, T1053.005), and deobfuscation (T1140) — and payloads that avoid a plaintext on-disk form through obfuscation (v1) or fileless execution (v3). These were verified after the trigger-bug fix by re-running each in isolation and attributing every detection to its own threat name, so they are genuine coverage gaps rather than measurement artefacts.
- **Fill.** The KTLT supplementary rule set — 2 YARA plus 11 Sigma rules — closes the measured gaps, alongside the enterprise hardening the mapping recommends per technique (the LSASS ASR rule deployed together with the Sigma rule, since ASR alone missed this variant; WDAC/AppLocker for the Regsvr32 LOLBin; and command-line and scheduled-task auditing). The recommendation for the discovery techniques (T1082, T1057) is detection only, because they rely on benign LOLBins that cannot be blocked without breaking legitimate use.

### 6.4 Scope and limitations of the rule set

The supplementary rules should be read against the same limitations that bound the measurements. They answer only the gaps observed under a single, default-ish consumer configuration, using the first Atomic test per technique and the EICAR proxy as a benign stand-in for real malware; a different configuration, a different atomic variant, or genuine malware could shift which layer catches what. The YARA rules carry a strong, live false-positive result (0 over 12,450 goodware files). The Sigma rules are logic-validated and additionally proven reachable from native Windows telemetry, which removed the Sysmon dependency that had blocked any live measurement; their live false-positive study nevertheless remains partial, at 0 false positives but across only 2 of the 11 rules, because the channels feeding the other nine need an audit policy that was not enabled on the host where the study ran. The deployed false-positive rate of those nine is therefore still an open item. The rule set is best understood as an evidence-backed starting point that maps directly to the measured gaps, to be re-validated once the tier-1 channels have accumulated a period of normal use.

## 7. Discussion, Limitations, Recommendations & Conclusion

### 7.1 Discussion: what Defender defended and what it missed

The measurements separate Microsoft Defender's genuine strengths from its behavioural blind spots with unusual clarity, because the two axes stress complementary detection layers. Axis A exercises the static signature engine against the same logical payload in four forms, and Axis B exercises the runtime/behavioural engine against eleven MITRE ATT&CK techniques.

**Where Defender works.** Three defensive layers performed exactly as designed:

- **Signature on raw on-disk content.** In Axis A, both variants that place a plaintext sample on disk were caught: v0 (bare sample) and v2 (decode-to-disk) were `detected` by the signature engine. The engine reliably recognises the known-bad byte pattern once it exists on disk in the clear.
- **AMSI on script content.** In Axis B, the only `detected` technique was T1059.001 (Mimikatz launched through PowerShell), flagged by the Antimalware Scan Interface at roughly 3.8 s latency. AMSI's visibility into the deobfuscated script buffer at runtime is the single behavioural win.
- **Tamper Protection self-defence.** T1562.001 (Impair Defenses — an attempt to disable Defender) was blocked by Tamper Protection. This was verified directly rather than through the event-window pipeline: real-time protection never dropped, event 5013 fired at the exact trigger time, and no configuration-change events (5007/5001) were emitted. Defender successfully protected its own controls from being switched off.

**Where Defender is blind.** Against the eleven Axis B techniques, Defender stopped 5 and missed 6 — a **detection rate of 45.5%**. The six genuine gaps span much of the post-compromise lifecycle:

| Category | Techniques missed (`not_detected`) |
| --- | --- |
| Discovery | T1082 System Information Discovery, T1057 Process Discovery |
| Execution | T1059.003 Windows cmd |
| Persistence | T1547.001 Registry Run Key, T1053.005 Scheduled Task |
| Defense evasion | T1140 Deobfuscate/Decode |

Axis A reinforces the same lesson from the payload side: v1 (string-encoded with XOR 0x5A + Base64) and v3 (in-memory/fileless) were both `not_detected`. The signature engine catches the known pattern only when it is materialised on disk in the clear; it misses the identical logic once it is obfuscated (v1) or never written to disk at all (v3). Taken together, the evidence describes a defender that is strong on *known content* — raw files, script buffers, and its own configuration — and makes a handful of narrow behavioural catches (one LSASS-dump method, AMSI on script content, a one-shot file-signature catch of a dropped scriptlet), but still lets discovery, command-shell execution, registry- and task-based persistence, and deobfuscation pass largely unremarked.

**The critical nuance: these verdicts survived a real measurement correction.** The headline moved during the study — from a provisional 18.2% to a verified 45.5% — when a trigger-orchestration bug was found: the behaviour axis had been running each atomic's *cleanup* instead of the attack, so techniques Defender actually catches were recorded as missed. After the fix the axis was re-run, and then checked against event-window contamination: every detection was reproduced in isolation and matched to its own threat name. That step confirmed the three corrected detections (the LSASS dump, the Windows Credential Manager dump, and the Regsvr32 scriptlet) and exposed one false positive — a T1059.003 "hit" that was actually the preceding Mimikatz test's remediation bleeding into the collection window. The six gaps are therefore properties of Defender's default behavioural coverage that were verified rather than assumed, which is precisely why a supplementary rule set is warranted.

**On measurement integrity.** The findings above are trustworthy because the measurement pipeline was corrected on real data rather than trusted on faith. The most consequential fix was the trigger-orchestration bug: the behaviour axis had invoked `Invoke-AtomicTest -Cleanup`, which runs an atomic's cleanup instead of the attack, so techniques Defender catches were recorded as missed; fixing it and re-running the axis is what moved the headline from 18.2% to 45.5%. Three further fixes hardened the scorer — detection attributed by axis, an evidenced Defender block scored as a detection, and a non-run (an uninstalled atomic that exits 0 without the "Executing test" marker) no longer counted as a run. Finally, because the scorer credits any in-window Defender event, every detection in the final run was re-verified in isolation and attributed to its own threat name, and T1562.001 is scored by direct RTP-state verification rather than the event window. The reported figures reflect these corrected, verified outcomes.

### 7.2 Limitations

The results should be read with the following honest caveats, each of which bounds how far the conclusions generalise:

- **Single atomic test per technique.** One Atomic test was run for each technique (test #1, or test #2 for T1057 and T1555). A `not_detected` result means *this particular* implementation evaded Defender, not that every variant of the technique would; conversely, T1218.010's detection is a first-encounter file catch that a modified scriptlet, or a re-run after remediation, might evade.
- **Default-ish consumer configuration.** The baseline is a near-default Windows 11 Pro install. Enterprise hardening (Defender for Endpoint EDR, tuned ASR, WDAC, audit policy) was out of scope and would likely change several outcomes.
- **Fidelity proves execution, not effect.** The fidelity model (built from `reset_ok`, `technique_ran`, `collect_window_complete`, `clean_before`, valid at ≥ 0.5) confirms that each atomic's stimulus was actually delivered. It does *not* confirm that the malicious effect occurred — only that the technique ran and Defender had the opportunity to react.
- **Sysmon unavailable, and the partial remedy.** Sysmon could not be loaded on the measurement VM (an image-level bug), so no Sysmon-sourced evidence was collected. The consequence for the rule set was addressed rather than merely recorded: because a Sigma backend maps the rule taxonomy onto whatever channel is available, a native-telemetry normalizer now feeds the rules from Security, System, PowerShell and Defender events, and a live false-positive study became possible for the first time. It returned 0 false positives, but over only 2 of the 11 rules — the `process_creation`, `registry_set` and `process_access` corpora need administrator rights and an audit policy that the measuring host did not have. T1003.001 in particular still depends on Sysmon Event ID 10 or an enforced ASR rule, because Windows does not expose the required SACL on the LSASS process object through `auditpol`.
- **EICAR is a benign proxy.** The malware payload is the EICAR industry test string, not live malware. It is a faithful proxy for *signature* behaviour (a universally-recognised known-bad pattern) but cannot model the heuristic, emulation, or cloud-reputation responses that genuine novel malware would provoke.

### 7.3 Recommendations

For a defender operating a comparable Windows 11 estate, the evidence supports five concrete actions:

1. **Deploy the supplementary rule set.** The two YARA rules (`KTLD_Encoded_Sample_On_Disk` and `KTLD_Payload_Loader_Binary`) and the eleven Sigma rules directly target the measured gaps — the encoded sample, the loader binary (which catches the fileless v3 by its dropper), and the nine `not_detected` techniques. The YARA rules validated live at 5/5 true positives with **0 false positives across 12,450 goodware files** (System32 + SysWOW64 + .NET Framework), so they can be deployed with low operational risk.
2. **Keep AMSI and Tamper Protection enabled.** These are Defender's two confirmed behavioural wins — AMSI caught the only `detected` technique, and Tamper Protection verifiably blocked the attempt to disable Defender. They are load-bearing and should never be turned off.
3. **Enable the LSASS-theft ASR rule as defence-in-depth.** Although the rule (`9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2`, Block mode) missed the specific T1003.001 atomic tested here, it costs little and covers other credential-dumping variants that were not exercised. A control that missed one variant is not a reason to leave the surface entirely open.
4. **Turn on command-line and scheduled-task auditing.** The discovery, LOLBin, cmd, and scheduled-task gaps are exactly the activity that process-command-line auditing surfaces. This is the native log source the Sigma rules are written against and the prerequisite for ever detecting these techniques.
5. **Constrain LOLBins with WDAC.** The Regsvr32 (T1218.010) and cmd (T1059.003) gaps are best addressed by application control. Windows Defender Application Control policies that restrict or audit abusable signed binaries close the living-off-the-land path that signature and behaviour both missed.

### 7.4 Future work

- **Broaden the atomic matrix.** Run every atomic test per technique, not only test #1, so that a single evasion is not read as a blanket gap. The ASR result shows how much variant choice matters.
- **Finish the live Sigma false-positive study.** The Sysmon dependency has been removed by the native-telemetry normalizer, so this is no longer blocked — it is merely incomplete. Enabling the tier-1 channels (`vm/enable_telemetry.ps1 -Apply -RegistrySacl`) on a host and letting it accumulate ordinary use would give the nine untested rules a real false-positive denominator. Sysmon remains relevant for one case only: T1003.001, where Event ID 10 or an enforced ASR rule is still required, because Windows does not expose the needed SACL on the LSASS process object through `auditpol`.
- **Widen the goodware false-positive corpus.** The YARA false-positive study (12,450 files) covered core system directories; extending it to third-party application binaries and installed software would strengthen the deployability claim.
- **Beyond the EICAR proxy.** Controlled testing with heuristic- and reputation-triggering samples (in a suitably isolated environment) would measure the engine layers that a benign test string cannot exercise.

### 7.5 Conclusion

Within a reproducible, automated framework, this work shows that Microsoft Defender on a near-default Windows 11 install defends content it already knows — raw on-disk samples, script buffers via AMSI, a few well-known runtime behaviours such as LSASS dumping, and its own configuration via Tamper Protection — but still misses much attacker *behaviour*. Across eleven ATT&CK techniques it stopped five and missed six (45.5%), and across four payload variants it caught only the two that wrote plaintext to disk, missing both the obfuscated and the fileless forms. That headline is itself a product of the study's measurement discipline: a trigger-orchestration bug had inflated the gap count until it was found, fixed, and the axis re-run, after which every detection was re-verified in isolation and attributed to its own threat. The supplementary rule set — two YARA rules validated at 5/5 true positives with zero false positives over 12,450 goodware files, plus eleven logic-validated Sigma rules that fill the six gaps and add defence-in-depth for three narrowly-caught techniques — demonstrates that the blind spots can be covered with maintainable, low-false-positive detections. Read honestly against its limitations (single atomics, a default-ish configuration, fidelity that proves execution rather than effect, manual threat-name attribution, the absence of Sysmon, and a benign EICAR proxy), the study delivers both a defensible measurement of where Defender's protection ends and a practical, validated starting point for extending it.
