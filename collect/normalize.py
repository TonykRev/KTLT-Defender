"""
Native-telemetry normalizer — maps Windows event records onto the Sigma field taxonomy.

Why this exists
---------------
The supplementary Sigma rules (M11) are written in the standard Sigma taxonomy (`Image`,
`CommandLine`, `ParentImage`, `TargetObject`, `GrantedAccess`, ...), which in practice is populated
by Sysmon. Sysmon could not be installed on the measurement VM (image-level bug), which blocked
live-telemetry validation of the rule set.

A real Sigma backend does not require Sysmon: it maps the rule's taxonomy onto whatever channel the
SIEM holds. This module is that mapping layer for native Windows channels, so the same rules can be
evaluated against Security / System / PowerShell / Defender events with no third-party agent:

    Sysmon 1           -> process_creation      Security 4688      -> process_creation
    Sysmon 13          -> registry_set          Security 4657      -> registry_set
    Sysmon 10          -> process_access        Security 4656/4663 -> process_access
    System 7045        -> service_install       Security 4697      -> service_install
    Security 4698      -> scheduled_task        PowerShell 4104    -> ps_script
    Defender 1121/1122 -> defender_asr

Output is a flat dict of Sigma field names plus `_category` (the rule's `logsource.category`),
`_source`, `_event_id` and `_time`. Fields the source channel does not carry are simply absent —
a rule that needs them will not fire, which is the honest outcome rather than a fabricated match.
"""
from __future__ import annotations

# Sigma logsource categories this normalizer can produce.
CATEGORIES = (
    "process_creation",
    "registry_set",
    "process_access",
    "service_install",
    "scheduled_task",
    "ps_script",
    "defender_asr",
)

# Which channels feed each category, and what they cost to turn on.
#   tier 0 = default Windows 11, no administrator, no configuration
#   tier 1 = administrator + audit policy (vm/enable_telemetry.ps1)
#   tier 2 = third-party agent (Sysmon)
TELEMETRY_TIERS = {
    ("sysmon", 1): 2, ("sysmon", 13): 2, ("sysmon", 10): 2,
    ("security", 4688): 1, ("security", 4657): 1, ("security", 4656): 1,
    ("security", 4663): 1, ("security", 4697): 1, ("security", 4698): 1,
    ("system", 7045): 0,
    ("powershell", 4104): 0,
    ("defender", 1121): 0, ("defender", 1122): 0,
}


def _key(name: str) -> str:
    """Channel field names are spelled inconsistently ('Process Name' vs 'ProcessName')."""
    return "".join(ch for ch in str(name).lower() if ch.isalnum())


def _get(data: dict, *names, default=None):
    if not isinstance(data, dict):
        return default
    index = {_key(k): v for k, v in data.items()}
    for n in names:
        v = index.get(_key(n))
        if v not in (None, ""):
            return v
    return default


def _put(out: dict, field: str, value):
    """Only map fields the source actually carries — never invent an empty value."""
    if value not in (None, ""):
        out[field] = value


def _join_reg_path(obj_name, value_name):
    """Security 4657 splits the key and the value name; Sigma's TargetObject is the full path."""
    if not obj_name:
        return None
    if not value_name:
        return obj_name
    return str(obj_name).rstrip("\\") + "\\" + str(value_name)


def normalize(ev) -> dict | None:
    """Map one EvidenceEvent onto the Sigma taxonomy. Returns None when there is no mapping."""
    source = getattr(ev, "source", None)
    try:
        eid = int(getattr(ev, "event_id", None))
    except (TypeError, ValueError):
        return None
    d = getattr(ev, "data", None) or {}
    out: dict = {}

    # --- process creation ----------------------------------------------------
    if (source, eid) == ("sysmon", 1):
        out["_category"] = "process_creation"
        _put(out, "Image", _get(d, "Image"))
        _put(out, "CommandLine", _get(d, "CommandLine"))
        _put(out, "ParentImage", _get(d, "ParentImage"))
        _put(out, "ParentCommandLine", _get(d, "ParentCommandLine"))
        _put(out, "OriginalFileName", _get(d, "OriginalFileName"))
        _put(out, "User", _get(d, "User"))
    elif (source, eid) == ("security", 4688):
        out["_category"] = "process_creation"
        _put(out, "Image", _get(d, "NewProcessName"))
        _put(out, "ParentImage", _get(d, "ParentProcessName"))
        # Present only when ProcessCreationIncludeCmdLine_Enabled is set (enable_telemetry.ps1).
        _put(out, "CommandLine", _get(d, "CommandLine"))
        _put(out, "User", _get(d, "SubjectUserName"))

    # --- registry ------------------------------------------------------------
    elif (source, eid) == ("sysmon", 13):
        out["_category"] = "registry_set"
        _put(out, "TargetObject", _get(d, "TargetObject"))
        _put(out, "Details", _get(d, "Details"))
        _put(out, "Image", _get(d, "Image"))
    elif (source, eid) == ("security", 4657):
        out["_category"] = "registry_set"
        _put(out, "TargetObject", _join_reg_path(_get(d, "ObjectName"), _get(d, "ObjectValueName")))
        _put(out, "Details", _get(d, "NewValue"))
        _put(out, "Image", _get(d, "ProcessName"))

    # --- handle to a process object (LSASS without Sysmon) -------------------
    elif (source, eid) == ("sysmon", 10):
        out["_category"] = "process_access"
        _put(out, "TargetImage", _get(d, "TargetImage"))
        _put(out, "GrantedAccess", _get(d, "GrantedAccess"))
        _put(out, "SourceImage", _get(d, "SourceImage"))
    elif (source, eid) in (("security", 4656), ("security", 4663)):
        out["_category"] = "process_access"
        # 4656/4663 name the target by object, and the opener by its image path.
        _put(out, "TargetImage", _get(d, "ObjectName"))
        _put(out, "GrantedAccess", _get(d, "AccessMask", "AccessList"))
        _put(out, "SourceImage", _get(d, "ProcessName"))

    # --- service installation ------------------------------------------------
    elif (source, eid) == ("system", 7045):
        out["_category"] = "service_install"
        _put(out, "ServiceName", _get(d, "ServiceName"))
        _put(out, "ImagePath", _get(d, "ImagePath"))
        _put(out, "ServiceType", _get(d, "ServiceType"))
        _put(out, "StartType", _get(d, "StartType"))
        _put(out, "AccountName", _get(d, "AccountName"))
    elif (source, eid) == ("security", 4697):
        out["_category"] = "service_install"
        _put(out, "ServiceName", _get(d, "ServiceName"))
        _put(out, "ImagePath", _get(d, "ServiceFileName"))
        _put(out, "ServiceType", _get(d, "ServiceType"))
        _put(out, "StartType", _get(d, "ServiceStartType"))
        _put(out, "AccountName", _get(d, "ServiceAccount"))

    # --- scheduled task ------------------------------------------------------
    elif (source, eid) == ("security", 4698):
        out["_category"] = "scheduled_task"
        _put(out, "TaskName", _get(d, "TaskName"))
        _put(out, "TaskContent", _get(d, "TaskContent"))
        _put(out, "User", _get(d, "SubjectUserName"))

    # --- PowerShell script block --------------------------------------------
    elif (source, eid) == ("powershell", 4104):
        out["_category"] = "ps_script"
        _put(out, "ScriptBlockText", _get(d, "ScriptBlockText"))
        _put(out, "Path", _get(d, "Path"))

    # --- Defender ASR --------------------------------------------------------
    elif (source, eid) in (("defender", 1121), ("defender", 1122)):
        out["_category"] = "defender_asr"
        _put(out, "RuleId", _get(d, "ID", "RuleId"))
        _put(out, "Path", _get(d, "Path"))
        _put(out, "ProcessName", _get(d, "Process Name", "ProcessName"))
        _put(out, "CommandLine", _get(d, "Target Commandline", "TargetCommandline"))
        _put(out, "ParentCommandLine", _get(d, "Parent Commandline", "ParentCommandline"))
        # 1121 = ASR blocked the operation, 1122 = audit mode, it would have been blocked.
        out["Action"] = "block" if eid == 1121 else "audit"
    else:
        return None

    out["_source"] = source
    out["_event_id"] = eid
    out["_time"] = getattr(ev, "time_created", "")
    out["_tier"] = TELEMETRY_TIERS.get((source, eid))
    return out


def normalize_many(events) -> list[dict]:
    """Normalize a list of EvidenceEvents, dropping those with no mapping."""
    out = []
    for ev in events or []:
        n = normalize(ev)
        if n:
            out.append(n)
    return out
