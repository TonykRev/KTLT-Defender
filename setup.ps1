<#
.SYNOPSIS
    One-shot environment setup for the KTLT-Defender measurement tool.

.DESCRIPTION
    Run this once after cloning the repository. It gets a fresh Windows 11 machine
    ready to BUILD the payloads and run the SAFE measurements:

      1. checks for Python 3.12+ and pip
      2. (optional) creates a .venv virtual environment
      3. installs the Python dependencies
             - requirements.txt         (pyyaml - required to run the tool)
             - requirements-report.txt  (python-docx / python-pptx / yara-python -
                                          report + rule validation; skip with -Minimal)
      4. verifies the Windows-native tools the tool shells out to
             - csc.exe        (.NET Framework 4.0.30319, ships with Windows)
             - MpCmdRun.exe   (Microsoft Defender, ships with Windows)
      5. creates the runtime output directories (db, payloads/out, report/out)
      6. (optional, -WithAtomic) installs Invoke-AtomicRedTeam for the Axis B engine
      7. runs a smoke check (config loads + optional unit tests)

    The script is idempotent and non-destructive: safe to run again at any time.
    It installs software only; it changes NO Defender or security setting, and it
    never runs an attack technique. The safety lock in config.yaml still applies.

.PARAMETER Minimal
    Install only the hard dependency (pyyaml). Skip the report/rule tooling.

.PARAMETER Venv
    Create and use a local .venv virtual environment instead of the current
    Python. Prints the activation command at the end.

.PARAMETER WithAtomic
    Also install the Invoke-AtomicRedTeam PowerShell module and the atomics
    folder (needed only for the Axis B behaviour engine). On a 'dev-win11'
    machine every invasive technique is still blocked by the tool's own guard.

.PARAMETER Test
    Run the full unit-test suite ("python -m unittest") at the end instead of
    the quick import smoke check.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\setup.ps1
        Default: installs pyyaml + report tooling into the current Python,
        verifies tooling, creates dirs, quick smoke check.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\setup.ps1 -Venv -Test
        Isolated .venv, everything installed, full test suite at the end.
#>
[CmdletBinding()]
param(
    [switch]$Minimal,
    [switch]$Venv,
    [switch]$WithAtomic,
    [switch]$Test
)

# --- Never keep going silently past an error we did not explicitly handle. ---
$ErrorActionPreference = 'Stop'

$Script:Warnings = @()
$ok   = "[ OK ]"
$warn = "[WARN]"
$info = "[ -- ]"

function Write-Head($text) {
    Write-Host ""
    Write-Host "=== $text ===" -ForegroundColor Cyan
}
function Add-Warning($text) {
    $Script:Warnings += $text
    Write-Host "$warn $text" -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# 0. Must run from the repository root.
# ---------------------------------------------------------------------------
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
Set-Location $RepoRoot
Write-Head "KTLT-Defender setup"
Write-Host "$info repository: $RepoRoot"

foreach ($marker in @('config.yaml', 'run_measure.py', 'requirements.txt')) {
    if (-not (Test-Path (Join-Path $RepoRoot $marker))) {
        Write-Host "[FAIL] '$marker' not found - run this script from the repo root." -ForegroundColor Red
        exit 1
    }
}

# ---------------------------------------------------------------------------
# 1. Locate a Python 3.12+ interpreter.
# ---------------------------------------------------------------------------
Write-Head "Python"

function Resolve-Python {
    # Prefer the launcher pinned to 3.12, then 3, then a bare python on PATH.
    $candidates = @(
        @{ exe = 'py';     args = @('-3.12') },
        @{ exe = 'py';     args = @('-3')    },
        @{ exe = 'python'; args = @()        }
    )
    foreach ($c in $candidates) {
        $cmd = Get-Command $c.exe -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        try {
            # No quotes in the Python so Windows PowerShell does not mangle the arg.
            $ver = & $c.exe @($c.args + @('-c', 'import sys;print(sys.version.split()[0])')) 2>$null
        } catch { continue }
        if ($LASTEXITCODE -ne 0 -or -not $ver) { continue }
        $parts = "$ver".Trim().Split('.')
        if ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 12) {
            return [pscustomobject]@{ Exe = $c.exe; Args = $c.args; Version = "$ver".Trim() }
        }
    }
    return $null
}

$py = Resolve-Python
if (-not $py) {
    Write-Host "[FAIL] Python 3.12+ was not found." -ForegroundColor Red
    Write-Host "       Install it from https://www.python.org/downloads/ (tick 'Add to PATH')" -ForegroundColor Red
    Write-Host "       or 'winget install Python.Python.3.12', then re-run this script." -ForegroundColor Red
    exit 1
}
# Base invocation for the interpreter we will drive.
$PyExe  = $py.Exe
$PyArgs = @($py.Args)
Write-Host "$ok Python $($py.Version)  ($PyExe $($PyArgs -join ' '))"

# ---------------------------------------------------------------------------
# 2. Optional virtual environment.
# ---------------------------------------------------------------------------
if ($Venv) {
    Write-Head "Virtual environment (.venv)"
    $VenvPath = Join-Path $RepoRoot '.venv'
    $VenvPy   = Join-Path $VenvPath 'Scripts\python.exe'
    if (Test-Path $VenvPy) {
        Write-Host "$ok .venv already exists - reusing it"
    } else {
        Write-Host "$info creating .venv ..."
        & $PyExe @PyArgs -m venv $VenvPath
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $VenvPy)) {
            Write-Host "[FAIL] could not create .venv" -ForegroundColor Red
            exit 1
        }
        Write-Host "$ok created .venv"
    }
    # From here on, drive the venv's interpreter directly.
    $PyExe  = $VenvPy
    $PyArgs = @()
}

# Helper: run "<python> -m ..." and fail loudly on a non-zero exit.
function Invoke-Py {
    param([string[]]$PyArguments, [string]$What)
    & $PyExe @PyArgs @PyArguments
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] $What (exit $LASTEXITCODE)" -ForegroundColor Red
        exit 1
    }
}

# ---------------------------------------------------------------------------
# 3. Python dependencies.
# ---------------------------------------------------------------------------
Write-Head "Python dependencies"

Write-Host "$info upgrading pip ..."
# pip prints progress to stderr; do not let that read as a failure.
try { & $PyExe @PyArgs -m pip install --upgrade pip --quiet 2>&1 | Out-Null } catch { }

Write-Host "$info installing requirements.txt (pyyaml) ..."
Invoke-Py @('-m', 'pip', 'install', '-r', 'requirements.txt', '--quiet') "pip install -r requirements.txt"
Write-Host "$ok required dependencies installed"

if ($Minimal) {
    Write-Host "$info -Minimal: skipping report/rule tooling (requirements-report.txt)"
} else {
    Write-Host "$info installing requirements-report.txt (python-docx / python-pptx / yara-python) ..."
    try {
        & $PyExe @PyArgs -m pip install -r requirements-report.txt --quiet
        if ($LASTEXITCODE -ne 0) { throw "pip exit $LASTEXITCODE" }
        Write-Host "$ok report/rule tooling installed"
    } catch {
        Add-Warning "optional report tooling failed to install ($_). The measurement tool still runs; report/slide generation and YARA tests will not. Re-run without -Minimal once resolved."
    }
}

# ---------------------------------------------------------------------------
# 4. Verify Windows-native tooling (shipped with Windows; we only check).
# ---------------------------------------------------------------------------
Write-Head "Windows tooling"

# Read the configured paths straight from config.yaml via the tool's own loader,
# so this check always matches what run_measure.py will actually use.
$cfgJson = & $PyExe @PyArgs -c "import json,common; c=common.load_config(); print(json.dumps({'csc': (c.get('tools') or {}).get('csc_exe'), 'glob': (c.get('tools') or {}).get('mpcmdrun_glob')}))" 2>$null
$cscPath = $null; $mpGlob = $null
if ($LASTEXITCODE -eq 0 -and $cfgJson) {
    try { $cfg = $cfgJson | ConvertFrom-Json; $cscPath = $cfg.csc; $mpGlob = $cfg.glob } catch { }
}

if ($cscPath -and (Test-Path $cscPath)) {
    Write-Host "$ok csc.exe       $cscPath"
} else {
    Add-Warning "csc.exe not found at '$cscPath'. It ships with the .NET Framework (Windows built-in). Needed to build the payloads; not needed for report/rule work."
}

if ($mpGlob) {
    $mp = Get-ChildItem -Path $mpGlob -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($mp) {
        Write-Host "$ok MpCmdRun.exe  $($mp.FullName)"
    } else {
        Add-Warning "MpCmdRun.exe not found via '$mpGlob'. It ships with Microsoft Defender. Needed for static scans (Axis A)."
    }
} else {
    Add-Warning "mpcmdrun_glob missing from config.yaml - cannot verify MpCmdRun.exe."
}

# ---------------------------------------------------------------------------
# 5. Runtime output directories.
# ---------------------------------------------------------------------------
Write-Head "Runtime directories"
foreach ($d in @('db', 'payloads\out', 'report\out')) {
    $full = Join-Path $RepoRoot $d
    if (Test-Path $full) {
        Write-Host "$ok $d (exists)"
    } else {
        New-Item -ItemType Directory -Path $full -Force | Out-Null
        Write-Host "$ok $d (created)"
    }
}

# ---------------------------------------------------------------------------
# 6. Optional: Invoke-AtomicRedTeam (Axis B behaviour engine).
# ---------------------------------------------------------------------------
if ($WithAtomic) {
    Write-Head "Invoke-AtomicRedTeam (Axis B)"
    Write-Host "$info Note: on a 'dev-win11' machine the tool still BLOCKS every invasive technique."
    if (Get-Module -ListAvailable -Name invoke-atomicredteam) {
        Write-Host "$ok invoke-atomicredteam module already installed"
    } else {
        try {
            Write-Host "$info installing from the PowerShell Gallery (current user) ..."
            if (-not (Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
                Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force | Out-Null
            }
            Install-Module -Name invoke-atomicredteam -Scope CurrentUser -Force -AllowClobber
            Write-Host "$ok invoke-atomicredteam module installed"
            Write-Host "$info to fetch the atomics content, run in an elevated shell:" -ForegroundColor DarkGray
            Write-Host "       Import-Module invoke-atomicredteam -Force" -ForegroundColor DarkGray
            Write-Host "       Install-AtomicRedTeam -getAtomics" -ForegroundColor DarkGray
        } catch {
            Add-Warning "could not install invoke-atomicredteam ($_). Axis B live runs need it; Axis A and the dry-run do not."
        }
    }
} else {
    Write-Host ""
    Write-Host "$info Invoke-AtomicRedTeam not installed (Axis B). Pass -WithAtomic if you need the behaviour engine."
}

# ---------------------------------------------------------------------------
# 7. Smoke check.
# ---------------------------------------------------------------------------
Write-Head "Smoke check"
Write-Host "$info config.yaml loads cleanly ..."
# PS double-quoted outer string, single-quoted Python inside: avoids the native-arg quote mangling.
Invoke-Py @('-c', "import common; c=common.load_config(); assert c['scoring']['states']; print('    config OK, machine_label =', (c.get('environment') or {}).get('machine_label'))") "config.yaml failed to load"
Write-Host "$ok config loads"

if ($Test) {
    Write-Host "$info running the unit-test suite (python -m unittest) ..."
    # unittest reports to stderr; do NOT merge with 2>&1 (PS 5.1 would wrap each line
    # as a NativeCommandError). Let it print to the console and read the real exit code.
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $PyExe @PyArgs -m unittest
    $testExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEAP
    if ($testExit -ne 0) {
        Add-Warning "unit tests reported failures (exit $testExit) - inspect the output above."
    } else {
        Write-Host "$ok unit tests passed"
    }
} else {
    Write-Host "$info skipping unit tests (pass -Test to run the full suite)"
}

# ---------------------------------------------------------------------------
# Summary.
# ---------------------------------------------------------------------------
Write-Head "Summary"
if ($Script:Warnings.Count -eq 0) {
    Write-Host "$ok Setup complete - no warnings." -ForegroundColor Green
} else {
    Write-Host "Setup finished with $($Script:Warnings.Count) warning(s):" -ForegroundColor Yellow
    foreach ($w in $Script:Warnings) { Write-Host "  - $w" -ForegroundColor Yellow }
}

Write-Host ""
Write-Host "Next steps:" -ForegroundColor Cyan
if ($Venv) {
    Write-Host "  Activate the venv first:  .\.venv\Scripts\Activate.ps1"
}
Write-Host "  Run the tests:            python -m unittest"
Write-Host "  Build the payloads:       powershell -ExecutionPolicy Bypass -File .\payloads\build.ps1"
Write-Host "  Dry-run a measurement:    python run_measure.py        (add --yes to go live)"
Write-Host "  Safety lock is in config.yaml -> environment.machine_label (currently guards this host)."
Write-Host ""
