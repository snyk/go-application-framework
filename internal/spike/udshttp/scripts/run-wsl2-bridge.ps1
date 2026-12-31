# SPIKE EE-4315: host-driven WSL 2 bridge probe (mirrors ADS test/wsl-e2e shape).
# Run from a Windows machine with WSL 2, non-elevated, from the GAF repo root:
#   powershell -NoProfile -ExecutionPolicy Bypass -File internal\spike\udshttp\scripts\run-wsl2-bridge.ps1
#
# Writes results to test/results/wsl2-bridge/results.json (gitignored pattern ok under temp).

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")).Path
$OutDir = Join-Path $RepoRoot "test\results\wsl2-bridge"
$Distro = "GAF-WSL-Bridge-Spike"
$Results = @()

function Add-Result([string]$Id, [string]$Status, [string]$Detail) {
    $script:Results += [pscustomobject]@{ id = $Id; status = $Status; detail = $Detail }
    Write-Host "[$Status] $Id — $Detail"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# --- Preflight ---
try {
    $status = & wsl.exe --status 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "wsl --status exit ${LASTEXITCODE}: $status" }
    Add-Result "preflight.wsl" "pass" $status.Trim()
} catch {
    Add-Result "preflight.wsl" "fail" "$_"
    $Results | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutDir "results.json")
    exit 1
}

$list = & wsl.exe -l -v 2>&1 | Out-String
Add-Result "preflight.wsl-list" "pass" $list.Trim()

# --- Build Windows binaries ---
$env:CGO_ENABLED = "0"
Push-Location $RepoRoot
try {
    & go build -o (Join-Path $OutDir "spike-uds-daemon.exe") ./cmd/spike-uds-daemon/
    if ($LASTEXITCODE -ne 0) { throw "daemon build failed" }
    & go build -o (Join-Path $OutDir "spike-uds-bridge.exe") ./cmd/spike-uds-bridge/
    if ($LASTEXITCODE -ne 0) { throw "bridge build failed" }
    Add-Result "build.binaries" "pass" "daemon+bridge built in $OutDir"
} catch {
    Add-Result "build.binaries" "fail" "$_"
    Pop-Location
    $Results | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutDir "results.json")
    exit 1
} finally {
    Pop-Location
}

$SocketDir = Join-Path $env:TEMP "gaf-uds"
New-Item -ItemType Directory -Force -Path $SocketDir | Out-Null
$SocketPath = Join-Path $SocketDir "d.sock"
if ($SocketPath.Length -ge 108) {
    Add-Result "socket.path-length" "fail" "socket path len $($SocketPath.Length) >= 108: $SocketPath"
    $Results | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutDir "results.json")
    exit 1
}
Add-Result "socket.path-length" "pass" "len=$($SocketPath.Length) path=$SocketPath"

# --- Start daemon ---
$daemon = Start-Process -FilePath (Join-Path $OutDir "spike-uds-daemon.exe") `
    -ArgumentList @("-socket", $SocketPath) -PassThru -WindowStyle Hidden `
    -RedirectStandardError (Join-Path $OutDir "daemon.err.log")
Start-Sleep -Seconds 1
if ($daemon.HasExited) {
    Add-Result "daemon.start" "fail" "daemon exited early: $(Get-Content (Join-Path $OutDir 'daemon.err.log') -Raw)"
    $Results | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutDir "results.json")
    exit 1
}
Add-Result "daemon.start" "pass" "pid=$($daemon.Id)"

$BridgeWin = Join-Path $OutDir "spike-uds-bridge.exe"
$drive = $BridgeWin.Substring(0, 1).ToLower()
$rest = $BridgeWin.Substring(2).Replace('\', '/')
$BridgeMnt = "/mnt/$drive$rest"
# Helper needs the Windows socket path, not the mount path.

try {
    # whoami via interop
    $who = & wsl.exe -e bash -lc "'$BridgeMnt' -whoami" 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Add-Result "interop.whoami" "fail" "exit=$LASTEXITCODE out=$who"
    } else {
        Add-Result "interop.whoami" "pass" $who.Trim()
    }

    # e2e token package
    $e2e = & wsl.exe -e bash -lc "SNYK_SPIKE_UDS_BRIDGE_EXE='$($BridgeWin.Replace('\','\\'))' '$BridgeMnt' -socket '$($SocketPath.Replace('\','\\'))' -profile default" 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Add-Result "e2e.token" "fail" "exit=$LASTEXITCODE out=$e2e"
    } else {
        Add-Result "e2e.token" "pass" $e2e.Trim()
    }

    # version mismatch
    $ver = & wsl.exe -e bash -lc "'$BridgeMnt' -socket '$($SocketPath.Replace('\','\\'))' -expect-version '9.9.9-wrong'" 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        Add-Result "fail.version-mismatch" "fail" "expected non-zero, got: $ver"
    } else {
        Add-Result "fail.version-mismatch" "pass" $ver.Trim()
    }

    # helper missing
    $miss = & wsl.exe -e bash -lc "/mnt/c/Windows/Temp/no-such-spike-uds-bridge.exe -whoami" 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        Add-Result "fail.helper-missing" "fail" "expected failure"
    } else {
        Add-Result "fail.helper-missing" "pass" $miss.Trim()
    }

    # daemon down
    Stop-Process -Id $daemon.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    $down = & wsl.exe -e bash -lc "'$BridgeMnt' -socket '$($SocketPath.Replace('\','\\'))'" 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        Add-Result "fail.daemon-down" "fail" "expected failure, got: $down"
    } else {
        Add-Result "fail.daemon-down" "pass" $down.Trim()
    }
} finally {
    if ($daemon -and -not $daemon.HasExited) {
        Stop-Process -Id $daemon.Id -Force -ErrorAction SilentlyContinue
    }
}

$failed = @($Results | Where-Object { $_.status -eq "fail" }).Count
$summary = [pscustomobject]@{
    schemaVersion = 1
    status        = $(if ($failed -gt 0) { "fail" } else { "pass" })
    summary       = [pscustomobject]@{
        pass = @($Results | Where-Object { $_.status -eq "pass" }).Count
        fail = $failed
    }
    checks        = $Results
}
$summary | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $OutDir "results.json")
Write-Host "Wrote $(Join-Path $OutDir 'results.json') status=$($summary.status)"
exit $(if ($failed -gt 0) { 1 } else { 0 })
