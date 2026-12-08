# restart-slice.ps1 -- ASCII only
# kill whatever listens on 8010, then start uvicorn detached from the workspace
$ErrorActionPreference = "Continue"
Set-Location -LiteralPath $PSScriptRoot

$tmp = Join-Path $PSScriptRoot ".tmp"
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

$conns = Get-NetTCPConnection -LocalPort 8010 -State Listen -ErrorAction SilentlyContinue
foreach ($c in $conns) {
    Write-Output ("killing pid " + $c.OwningProcess)
    Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 1500

$env:PLAYWRIGHT_BROWSERS_PATH = Join-Path $PSScriptRoot ".browsers"
$env:PIP_CACHE_DIR            = Join-Path $PSScriptRoot ".pip-cache"
$env:TEMP                     = $tmp
$env:TMP                      = $tmp
$env:PYTHONIOENCODING         = "utf-8"

# ---- pick a REAL Chrome/Edge: Google flags the bundled Chromium as an insecure browser ----
if (-not $env:SLICE_BROWSER_PATH) {
    $cands = @(
        (Join-Path $env:ProgramFiles "Google\Chrome\Application\chrome.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Google\Chrome\Application\chrome.exe"),
        (Join-Path $env:LOCALAPPDATA "Google\Chrome\Application\chrome.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Microsoft\Edge\Application\msedge.exe"),
        (Join-Path $env:ProgramFiles "Microsoft\Edge\Application\msedge.exe")
    )
    foreach ($c in $cands) {
        if ($c -and (Test-Path -LiteralPath $c)) { $env:SLICE_BROWSER_PATH = $c; break }
    }
}
if ($env:SLICE_BROWSER_PATH) {
    Write-Output ("browser = " + $env:SLICE_BROWSER_PATH)
} else {
    Write-Output "browser = BUNDLED CHROMIUM (Google will reject it!)"
}

$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $py)) {
    Write-Output ("!! .venv not found: " + $py)
    Write-Output "!! Run this first (it creates the venv and installs deps):"
    Write-Output "!!   powershell -NoProfile -ExecutionPolicy Bypass -File run-slice.ps1"
    return
}

# ---- bind address ----
# default: loopback only (safe).
# to reach it from your own PC, set SLICE_HOST=0.0.0.0 (see start-public.cmd).
# The panel has its own username/password login, so no token is needed;
# the first start prints a random password and writes it to app\auth.txt.
$bindHost = if ($env:SLICE_HOST) { $env:SLICE_HOST } else { "127.0.0.1" }
$bindPort = if ($env:SLICE_PORT) { $env:SLICE_PORT } else { "8010" }

$out = Join-Path $tmp "server.log"
$err = Join-Path $tmp "server.err.log"

$p = Start-Process -FilePath $py `
    -ArgumentList @("-m","uvicorn","main:app","--host",$bindHost,"--port",$bindPort,
                    "--app-dir","app") `
    -WorkingDirectory $PSScriptRoot `
    -RedirectStandardOutput $out -RedirectStandardError $err `
    -WindowStyle Hidden -PassThru
Write-Output ("started pid " + $p.Id)
Write-Output ("listening on " + $bindHost + ":" + $bindPort)
if ($bindHost -ne "127.0.0.1") {
    Write-Output ("reachable at : http://<this-host>:" + $bindPort + "/   (login required)")
    Write-Output ("login        : see app\auth.txt (or set SLICE_USER / SLICE_PASS)")
    Write-Output ("firewall     : netsh advfirewall firewall add rule name=""dola-slice"" dir=in action=allow protocol=TCP localport=" + $bindPort)
}

Start-Sleep -Seconds 5
# /login 不需要登录，用它做健康检查（打 /api/env 会得到 401，那是正常的）
try {
    $r = Invoke-WebRequest -Uri "http://127.0.0.1:8010/login" -UseBasicParsing -TimeoutSec 8
    Write-Output ("health     : OK (" + $r.StatusCode + ")")
} catch {
    $code = $null
    if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
    if ($code) { Write-Output ("health     : OK (" + $code + ")") }
    else { Write-Output ("health     : FAILED - " + $_.Exception.Message) }
}
