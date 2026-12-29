<#
.SYNOPSIS
  Runs forensicsuite. (app.py) as a Windows service via NSSM (backend only).

.DESCRIPTION
  Registers app.py (next to this script) as the auto-start service
  "ForensicSuite" running under NSSM, listening on 127.0.0.1:19292, with
  logs in .\logs. This is the BACKEND only - it is not reachable from the
  network directly. IIS fronts it (see install_iis.ps1):
    http://report.audit.phoenixitpark.com:9292  ->  IIS site  ->  127.0.0.1:19292

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install_nssm.ps1
  # Remove the service:
  powershell -ExecutionPolicy Bypass -File .\install_nssm.ps1 -Remove

.NOTES
  Must be run from an ELEVATED (Administrator) PowerShell.
  NSSM is located automatically (PATH, .\nssm.exe, or C:\nssm-2.24\win64\nssm.exe);
  override with -NssmPath C:\path\to\nssm.exe if needed.
  Parameters: -Port (default 19292, backend), -HostAddress (default 127.0.0.1).
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "ForensicSuite",
    [int]$Port = 19292,
    [string]$HostAddress = "127.0.0.1",
    [string]$NssmPath = "",
    [switch]$Remove
)

$ErrorActionPreference = "Stop"
$AppDir  = $PSScriptRoot
$AppPy   = Join-Path $AppDir "app.py"
$RuleName = "ForensicSuite Report (TCP $Port)"

function Assert-Admin {
    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        throw "Administrator rights required. Open PowerShell 'Run as administrator', then run:`n  powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    }
}

function Find-Nssm([string]$Explicit) {
    if ($Explicit) { if (Test-Path $Explicit) { return $Explicit } ; throw "NSSM not found at: $Explicit" }
    $cmd = Get-Command nssm.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($candidate in @(
        (Join-Path $AppDir "nssm.exe"),
        "C:\nssm-2.24\win64\nssm.exe",
        "C:\nssm\win64\nssm.exe",
        "C:\Program Files\nssm\nssm.exe"
    )) { if (Test-Path $candidate) { return $candidate } }
    throw "nssm.exe not found. Put nssm.exe next to this script, add it to PATH, or pass -NssmPath C:\path\to\nssm.exe"
}

function Find-Python {
    if (Test-Path "C:\Program Files\Python310\python.exe") { return "C:\Program Files\Python310\python.exe" }
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue |
          Where-Object { $_.Source -notlike "*\WindowsApps\*" } | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    throw "python.exe not found. Install Python 3.10+ (64-bit) and re-run."
}

Assert-Admin
$nssm = Find-Nssm $NssmPath

if ($Remove) {
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        & $nssm stop $ServiceName 2>$null | Out-Null
        Start-Sleep -Seconds 1
        & $nssm remove $ServiceName confirm | Out-Null
        Write-Host "Service '$ServiceName' removed."
    } else {
        Write-Host "Service '$ServiceName' is not installed; nothing to remove."
    }
    if (Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue) {
        Remove-NetFirewallRule -DisplayName $RuleName
        Write-Host "Firewall rule '$RuleName' removed."
    }
    return
}

if (-not (Test-Path $AppPy)) { throw "app.py not found next to this script ($AppPy)" }
$python = Find-Python
& $python -c "import flask" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Flask is not installed for $python. Install it with:`n  & `"$python`" -m pip install flask"
}

$logDir  = Join-Path $AppDir "logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$stdoutLog = Join-Path $logDir "stdout.log"
$stderrLog = Join-Path $logDir "stderr.log"

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    & $nssm stop $ServiceName 2>$null | Out-Null
    Start-Sleep -Seconds 1
    Write-Host "Service '$ServiceName' already exists - updating its settings..."
} else {
    & $nssm install $ServiceName $python | Out-Null
    Write-Host "Service '$ServiceName' installed."
}

& $nssm set $ServiceName Application $python | Out-Null
& $nssm set $ServiceName AppParameters "`"$AppPy`"" | Out-Null
& $nssm set $ServiceName AppDirectory $AppDir | Out-Null
& $nssm set $ServiceName DisplayName "ForensicSuite Report Generator (backend)" | Out-Null
& $nssm set $ServiceName Description "forensicsuite. backend app on http://${HostAddress}:$Port - fronted by IIS at http://report.audit.phoenixitpark.com:9292" | Out-Null
& $nssm set $ServiceName Start SERVICE_AUTO_START | Out-Null
& $nssm set $ServiceName AppStdout $stdoutLog | Out-Null
& $nssm set $ServiceName AppStderr $stderrLog | Out-Null
& $nssm set $ServiceName AppRotateFiles 1 | Out-Null
& $nssm set $ServiceName AppRotateBytes 10485760 | Out-Null
& $nssm set $ServiceName AppEnvironmentExtra "PORT=$Port" "HOST=$HostAddress" "PYTHONUNBUFFERED=1" | Out-Null

# A firewall rule is only needed if the backend is bound beyond loopback
# (in the IIS setup it binds 127.0.0.1 and IIS handles port 9292 instead).
if ($HostAddress -notin @("127.0.0.1", "localhost", "::1")) {
    if (-not (Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue)) {
        try {
            New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Protocol TCP `
                -LocalPort $Port -Action Allow -Profile Any | Out-Null
            Write-Host "Firewall rule '$RuleName' created."
        } catch {
            Write-Warning "Could not create firewall rule (group policy may control it): $($_.Exception.Message)"
        }
    }
}

& $nssm start $ServiceName | Out-Null
Start-Sleep -Seconds 2

$healthy = $false
for ($i = 0; $i -lt 5 -and -not $healthy; $i++) {
    try {
        $health = Invoke-RestMethod -Uri "http://$HostAddress`:$Port/health" -TimeoutSec 3
        if ($health.status -eq "ok") { $healthy = $true }
    } catch { Start-Sleep -Seconds 1 }
}
if (-not $healthy) {
    throw "Service started but http://$HostAddress`:$Port/health did not respond. Check logs: $stderrLog"
}

Write-Host ""
Write-Host "forensicsuite. backend is running as service '$ServiceName'." -ForegroundColor Green
Write-Host "  Backend: http://$HostAddress`:$Port  (loopback only - reached via IIS)"
Write-Host "  Domain : http://report.audit.phoenixitpark.com:9292  (IIS site, see install_iis.ps1)"
Write-Host "  Logs   : $logDir"
