<#
.SYNOPSIS
    Enable the tier-1 native telemetry the supplementary Sigma rule set consumes (KTLT-Defender M11).

.DESCRIPTION
    The rule set is written in the Sigma taxonomy, normally fed by Sysmon. Sysmon could not be
    installed on the measurement VM, so collect/normalize.py maps native Windows channels onto the
    same taxonomy instead. Two of those channels are on by default and need nothing from this script:

        System 7045                         service installed          (tier 0)
        Microsoft-Windows-PowerShell 4104   suspicious script blocks   (tier 0, partial)
        Windows Defender 1121/1122          ASR block / audit          (tier 0)

    The rest require an audit policy and administrator rights. This script turns those on:

        Security 4688   process creation, including the command line
        Security 4697   service installed
        Security 4698   scheduled task created
        Security 4657   registry value modified      (also needs a SACL - see -RegistrySacl)
        PowerShell 4104 every script block, not only the ones Windows already finds suspicious

    SAFETY: this only ADDS auditing and logging. It does not disable, weaken or reconfigure Windows
    Defender, and it changes no security control. It is therefore allowed on dev-win11 as well as
    cloud-vm, unlike the invasive Atomic techniques. Everything it changes is reversible with
    -Revert, and the previous audit policy is backed up first.

.PARAMETER Apply
    Make the changes. Without it the script only reports the current state (dry run).

.PARAMETER Revert
    Restore the audit policy from the backup and undo the registry settings this script made.

.PARAMETER RegistrySacl
    Additionally place an audit SACL on the current user's Run key, so modifying it emits 4657.
    Without this, "Registry" auditing is enabled but no key is actually audited.

.EXAMPLE
    # From an ELEVATED PowerShell, in the repo root:
    .\vm\enable_telemetry.ps1                  # dry run - show what is on and what would change
    .\vm\enable_telemetry.ps1 -Apply -RegistrySacl
    python rules\sigma_fp_scan.py --days 7     # now exercises the process_creation rules too
    .\vm\enable_telemetry.ps1 -Revert
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$Revert,
    [switch]$RegistrySacl
)

$ErrorActionPreference = 'Stop'

$AuditKey   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$SblKey     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$BackupDir  = Join-Path $PSScriptRoot 'telemetry-backup'
$BackupCsv  = Join-Path $BackupDir 'auditpol-before.csv'
$RunKeyPath = 'Software\Microsoft\Windows\CurrentVersion\Run'

# Audit subcategories -> the event IDs the rule set needs from them.
$Subcategories = @(
    @{ Name = 'Process Creation';           Events = '4688 process creation' }
    @{ Name = 'Security System Extension';  Events = '4697 service installed' }
    @{ Name = 'Other Object Access Events'; Events = '4698 scheduled task created' }
    @{ Name = 'Registry';                   Events = '4657 registry value modified' }
)

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-AuditPol {
    # Windows PowerShell turns a native command's stderr into an ErrorRecord, which with
    # $ErrorActionPreference='Stop' kills the script. auditpol writes to stderr whenever it is run
    # without administrator rights, so every call goes through here.
    param([string[]]$ArgList)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & auditpol.exe @ArgList 2>&1 | ForEach-Object { "$_" } }
    catch { @() }
    finally { $ErrorActionPreference = $prev }
}

function Show-State {
    Write-Host "`nCurrent state" -ForegroundColor Cyan
    foreach ($s in $Subcategories) {
        $out  = Invoke-AuditPol @('/get', "/subcategory:$($s.Name)")
        $line = $out | Select-String -SimpleMatch $s.Name | Select-Object -First 1
        $txt = if ($line) { ($line.ToString() -replace '\s{2,}', ' ').Trim() } else { '(unreadable - needs administrator)' }
        "  {0,-34} {1}" -f $s.Events, $txt | Write-Host
    }
    $cmdline = if (Test-Path $AuditKey) { (Get-ItemProperty $AuditKey).ProcessCreationIncludeCmdLine_Enabled } else { $null }
    "  {0,-34} {1}" -f '4688 command line captured', $(if ($cmdline -eq 1) { 'on' } else { 'off' }) | Write-Host
    $sbl = if (Test-Path $SblKey) { (Get-ItemProperty $SblKey).EnableScriptBlockLogging } else { $null }
    "  {0,-34} {1}" -f '4104 full script block logging', $(if ($sbl -eq 1) { 'on' } else { 'off (suspicious blocks only)' }) | Write-Host
}

function Set-RunKeyAudit([switch]$Remove) {
    # 4657 needs an audit SACL on the key itself, not just the Registry subcategory.
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(
        $RunKeyPath, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::ChangePermissions -bor
        [System.Security.AccessControl.RegistryRights]::ReadPermissions)
    if (-not $key) { Write-Warning "Run key not found: HKCU\$RunKeyPath"; return }
    try {
        $acl  = $key.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Audit)
        $rule = New-Object System.Security.AccessControl.RegistryAuditRule(
            'Everyone',
            [System.Security.AccessControl.RegistryRights]::SetValue -bor
            [System.Security.AccessControl.RegistryRights]::CreateSubKey,
            [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AuditFlags]::Success)
        if ($Remove) { [void]$acl.RemoveAuditRuleAll($rule) } else { $acl.AddAuditRule($rule) }
        $key.SetAccessControl($acl)
        Write-Host ("  Run-key audit SACL {0}" -f $(if ($Remove) { 'removed' } else { 'added' })) -ForegroundColor Green
    } finally { $key.Close() }
}

# --------------------------------------------------------------------------- main
Write-Host "KTLT-Defender - native telemetry for the supplementary rule set" -ForegroundColor Cyan
Write-Host "This script only ADDS auditing. It does not change Windows Defender or any security control."

if (-not (Test-Admin)) {
    Write-Warning "Not running as administrator. The Security channel cannot be read or configured."
    Write-Host   "Re-run from an elevated PowerShell to apply or revert." -ForegroundColor Yellow
}

Show-State

if ($Revert) {
    if (-not (Test-Admin)) { Write-Error "-Revert needs administrator."; exit 1 }
    Write-Host "`nReverting" -ForegroundColor Cyan
    if (Test-Path $BackupCsv) {
        Invoke-AuditPol @('/restore', "/file:$BackupCsv") | Out-Null
        Write-Host "  audit policy restored from $BackupCsv" -ForegroundColor Green
    } else {
        Write-Warning "  no backup at $BackupCsv - audit policy left as it is"
    }
    if (Test-Path $AuditKey) {
        Remove-ItemProperty -Path $AuditKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -ErrorAction SilentlyContinue
        Write-Host "  4688 command-line capture removed" -ForegroundColor Green
    }
    if (Test-Path $SblKey) {
        Remove-Item -Path $SblKey -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  full script block logging removed" -ForegroundColor Green
    }
    if ($RegistrySacl) { Set-RunKeyAudit -Remove }
    Show-State
    exit 0
}

if (-not $Apply) {
    Write-Host "`nDry run. Would enable:" -ForegroundColor Yellow
    foreach ($s in $Subcategories) { "  auditpol success on '{0}' -> {1}" -f $s.Name, $s.Events | Write-Host }
    Write-Host "  ProcessCreationIncludeCmdLine_Enabled = 1   (command line inside 4688)"
    Write-Host "  EnableScriptBlockLogging = 1                (every 4104 script block)"
    if ($RegistrySacl) { Write-Host "  audit SACL on HKCU\$RunKeyPath            (4657 on Run-key writes)" }
    Write-Host "`nRe-run with -Apply from an elevated PowerShell to make these changes." -ForegroundColor Yellow
    exit 0
}

if (-not (Test-Admin)) { Write-Error "-Apply needs administrator."; exit 1 }

Write-Host "`nApplying" -ForegroundColor Cyan
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
if (-not (Test-Path $BackupCsv)) {
    Invoke-AuditPol @('/backup', "/file:$BackupCsv") | Out-Null
    Write-Host "  audit policy backed up to $BackupCsv" -ForegroundColor Green
} else {
    Write-Host "  backup already exists, keeping the original: $BackupCsv" -ForegroundColor Green
}

foreach ($s in $Subcategories) {
    Invoke-AuditPol @('/set', "/subcategory:$($s.Name)", '/success:enable') | Out-Null
    Write-Host ("  enabled: {0,-28} -> {1}" -f $s.Name, $s.Events) -ForegroundColor Green
}

New-Item -Path $AuditKey -Force | Out-Null
New-ItemProperty -Path $AuditKey -Name 'ProcessCreationIncludeCmdLine_Enabled' `
                 -Value 1 -PropertyType DWord -Force | Out-Null
Write-Host "  enabled: command line inside 4688" -ForegroundColor Green

New-Item -Path $SblKey -Force | Out-Null
New-ItemProperty -Path $SblKey -Name 'EnableScriptBlockLogging' `
                 -Value 1 -PropertyType DWord -Force | Out-Null
Write-Host "  enabled: full PowerShell script block logging (4104)" -ForegroundColor Green

if ($RegistrySacl) { Set-RunKeyAudit }

Show-State
Write-Host "`nDone. Note: 4656/4663 on lsass.exe (the T1003.001 rule) additionally needs a SACL on" -ForegroundColor Yellow
Write-Host "the LSASS process object, which Windows does not expose through auditpol; that rule" -ForegroundColor Yellow
Write-Host "stays dependent on Sysmon EID 10 or an ASR rule. Everything else is now collectable." -ForegroundColor Yellow
Write-Host "`nNext:  python rules\sigma_fp_scan.py --days 7" -ForegroundColor Cyan
