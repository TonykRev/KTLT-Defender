"""
M5 — Log collector. Specification: docs/specs/M5-log_collector.md

Given a TIME WINDOW [start, end] (ISO8601, UTC), returns evidence events from the native Windows
channels configured in `config.yaml -> evidence`:

  Tier 0 — available on a default Windows 11, no extra configuration, no administrator:
    (a) Microsoft-Windows-Windows Defender/Operational   (1116/1117/1121/1122/...)
    (b) System                                           (7045 service installed)
    (c) Microsoft-Windows-PowerShell/Operational         (4104 script block)
  Tier 1 — needs administrator and the audit policy enabled by vm/enable_telemetry.ps1:
    (d) Security                                         (4688/4697/4698/4657/4656/4663)
  Optional:
    (e) Microsoft-Windows-Sysmon/Operational             (if Sysmon is installed)

Each record carries its EventData name/value pairs in `.data`, which collect/normalize.py maps onto
the Sigma field taxonomy. Uses PowerShell Get-WinEvent (FilterHashtable StartTime/EndTime) via
common.run_powershell. Does NOT score anything — only returns raw evidence for the scorer. A channel
that is absent, disabled or unreadable (e.g. Security without administrator) yields an empty list:
collecting evidence must never raise.
"""
from __future__ import annotations
import json
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone

import common

# Caps applied inside PowerShell so one noisy channel cannot blow up the JSON payload.
MAX_EVENTS_DEFAULT = 2000
MAX_MESSAGE_CHARS = 2000
MAX_DATA_CHARS = 8000


@dataclass
class EvidenceEvent:
    source: str          # 'defender' | 'sysmon' | 'security' | 'system' | 'powershell'
    event_id: int
    time_created: str    # ISO8601
    message: str
    raw: dict = field(default_factory=dict)
    data: dict = field(default_factory=dict)   # EventData name -> value (for the Sigma normalizer)


def _norm_iso(iso: str) -> str:
    """Normalize ISO8601 to UTC ('Z'); strings without a timezone are treated as UTC."""
    s = str(iso).strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _build_script(log_name: str, start_iso: str, end_iso: str,
                  event_ids=None, max_events: int = MAX_EVENTS_DEFAULT) -> str:
    """PowerShell: filter by the window (UTC -> local for FilterHashtable), emit ASCII-safe JSON
    carrying Id, TimeCreated, Message and the EventData name/value pairs."""
    log = log_name.replace("'", "''")
    s = _norm_iso(start_iso)
    e = _norm_iso(end_iso)
    ids = ""
    if event_ids:
        wanted = ",".join(str(int(i)) for i in event_ids)
        ids = f"$flt['Id']=@({wanted}); "
    return (
        "$ErrorActionPreference='SilentlyContinue'; "
        f"$s=[DateTimeOffset]::Parse('{s}').LocalDateTime; "
        f"$e=[DateTimeOffset]::Parse('{e}').LocalDateTime; "
        f"$flt=@{{LogName='{log}'; StartTime=$s; EndTime=$e}}; " + ids +
        f"$ev=@(Get-WinEvent -FilterHashtable $flt -MaxEvents {int(max_events)} "
        "-ErrorAction SilentlyContinue | ForEach-Object { "
        "$d=@{}; "
        "try { $x=[xml]$_.ToXml(); foreach($n in $x.Event.EventData.Data){ "
        "$nm=[string]$n.Name; if($nm){ $v=[string]$n.'#text'; "
        f"if($v.Length -gt {MAX_DATA_CHARS}){{$v=$v.Substring(0,{MAX_DATA_CHARS})}}; $d[$nm]=$v }} }} }} catch {{}} "
        "$m=[string]$_.Message; "
        f"if($m.Length -gt {MAX_MESSAGE_CHARS}){{$m=$m.Substring(0,{MAX_MESSAGE_CHARS})}} "
        "[pscustomobject]@{Id=$_.Id; "
        "TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o'); Message=$m; Data=$d} }); "
        "if ($ev.Count -eq 0) { '[]' } else { "
        "$j=ConvertTo-Json -InputObject $ev -Compress -Depth 6; "
        # Escape non-ASCII characters so the result does not depend on the stdout code page.
        r"[regex]::Replace($j,'[^\x00-\x7F]',{param($m) '\u{0:x4}' -f [int][char]$m.Value}) }"
    )


def _parse(stdout: str, source: str) -> list[EvidenceEvent]:
    out = (stdout or "").strip()
    if not out:
        return []
    try:
        data = json.loads(out)
    except (ValueError, TypeError):
        return []
    if data is None:
        return []
    if isinstance(data, dict):  # 1 event -> object instead of list
        data = [data]
    if not isinstance(data, list):
        return []
    events: list[EvidenceEvent] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        try:
            eid = int(item.get("Id"))
        except (TypeError, ValueError):
            continue
        fields = item.get("Data")
        if not isinstance(fields, dict):
            fields = {}
        events.append(EvidenceEvent(
            source=source,
            event_id=eid,
            time_created=str(item.get("TimeCreated") or ""),
            message=str(item.get("Message") or ""),
            raw=item,
            data={str(k): ("" if v is None else str(v)) for k, v in fields.items()},
        ))
    return events


def _collect(log_name, source: str, start_iso: str, end_iso: str,
             event_ids=None, max_events: int = MAX_EVENTS_DEFAULT) -> list[EvidenceEvent]:
    if not log_name:
        return []
    try:
        script = _build_script(log_name, start_iso, end_iso, event_ids, max_events)
        cp = common.run_powershell(script, timeout=90)
        return _parse(getattr(cp, "stdout", ""), source)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return []
    except Exception:  # evidence collection must not crash the measurement pipeline
        return []


def _ev(cfg: dict) -> dict:
    return (cfg or {}).get("evidence") or {}


def _ids(cfg: dict, key: str):
    """Event-id filter from config; None means 'no filter' (take every id on the channel)."""
    v = _ev(cfg).get(key)
    if not v:
        return None
    if isinstance(v, dict):      # mapping id -> description
        v = list(v.keys())
    try:
        return [int(i) for i in v]
    except (TypeError, ValueError):
        return None


def collect_defender_events(start_iso: str, end_iso: str, cfg: dict) -> list[EvidenceEvent]:
    """Defender Operational events within [start, end] (detection, behaviour, ASR 1121/1122)."""
    return _collect(_ev(cfg).get("defender_log"), "defender", start_iso, end_iso)


def collect_sysmon_events(start_iso: str, end_iso: str, cfg: dict) -> list[EvidenceEvent]:
    """Sysmon events within [start, end] (empty if Sysmon is not installed)."""
    return _collect(_ev(cfg).get("sysmon_log"), "sysmon", start_iso, end_iso)


def collect_security_events(start_iso: str, end_iso: str, cfg: dict) -> list[EvidenceEvent]:
    """Security-log audit events (4688/4697/4698/4657/4656/4663).

    Tier 1: needs administrator AND the audit policy enabled (vm/enable_telemetry.ps1). Without
    either, the channel is unreadable and this returns [] rather than failing the measurement.
    """
    return _collect(_ev(cfg).get("security_log"), "security", start_iso, end_iso,
                    _ids(cfg, "security_event_ids"))


def collect_system_events(start_iso: str, end_iso: str, cfg: dict) -> list[EvidenceEvent]:
    """System-log events (7045 service installed). Tier 0: on by default, no administrator needed."""
    return _collect(_ev(cfg).get("system_log"), "system", start_iso, end_iso,
                    _ids(cfg, "system_event_ids"))


def collect_powershell_events(start_iso: str, end_iso: str, cfg: dict) -> list[EvidenceEvent]:
    """PowerShell Operational events (4104 script block text).

    Tier 0 partially: Windows always logs script blocks it deems suspicious. Full coverage of every
    script block needs Script Block Logging on (vm/enable_telemetry.ps1).
    """
    return _collect(_ev(cfg).get("powershell_log"), "powershell", start_iso, end_iso,
                    _ids(cfg, "powershell_event_ids"))


COLLECTORS = (
    collect_defender_events,
    collect_sysmon_events,
    collect_security_events,
    collect_system_events,
    collect_powershell_events,
)


def collect_all(start_iso: str, end_iso: str, cfg: dict) -> list[EvidenceEvent]:
    """Merge every configured channel, sorted by time. A channel absent from the config is skipped."""
    evs: list[EvidenceEvent] = []
    for fn in COLLECTORS:
        evs.extend(fn(start_iso, end_iso, cfg))
    return sorted(evs, key=lambda x: x.time_created)
