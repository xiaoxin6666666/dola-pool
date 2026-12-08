# stop-slice.ps1 -- ASCII only
# Stop the slice server (whatever listens on the port) and optionally
# close every browser window we started.
#
#   powershell -File stop-slice.ps1                 -> stop server only
#   powershell -File stop-slice.ps1 -Browsers       -> also close our browsers
#   powershell -File stop-slice.ps1 -BrowsersOnly    -> only close browsers
#
# It NEVER touches your own Edge/Chrome: browsers are matched by
# --remote-debugging-port / --user-data-dir pointing at this project.
param(
    [switch]$Browsers,
    [switch]$BrowsersOnly
)

$ErrorActionPreference = "Continue"
Set-Location -LiteralPath $PSScriptRoot

$bindPort = if ($env:SLICE_PORT) { $env:SLICE_PORT } else { "8010" }

function Stop-Listeners {
    param([string]$Port)
    $n = 0
    $conns = Get-NetTCPConnection -LocalPort ([int]$Port) -State Listen -ErrorAction SilentlyContinue
    foreach ($c in $conns) {
        Write-Output ("stopping server pid " + $c.OwningProcess + " (port " + $Port + ")")
        Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
        $n = $n + 1
    }
    if ($n -eq 0) {
        Write-Output ("port " + $Port + ": nothing listening")
    }
    Start-Sleep -Milliseconds 1200
    $left = Get-NetTCPConnection -LocalPort ([int]$Port) -State Listen -ErrorAction SilentlyContinue
    if ($left) {
        Write-Output ("!! still listening on " + $Port + " -- retry, or check with: netstat -ano | findstr :" + $Port)
    } else {
        Write-Output ("port " + $Port + ": free")
    }
}

function Close-OurBrowsers {
    $py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
    if (-not (Test-Path -LiteralPath $py)) {
        Write-Output "!! .venv not found -- cannot close browsers from here."
        Write-Output "!! Start the panel once (start.cmd) and use its"
        Write-Output "!! 'close all browser windows' button instead."
        Write-Output "!! Do NOT blanket-kill msedge.exe: that also kills your own Edge."
        return
    }
    $code = "import sys; sys.path.insert(0, 'app'); import login_flow as L; " +
            "rows = L.list_our_browsers(); " +
            "print('our browser processes: ' + str(len(rows))); " +
            "res = L.sweep_browsers(); " +
            "print('closed: ' + str(len(res.get('killed') or []))); " +
            "print('temp profiles removed: ' + str(len(L._cleanup_grab_profiles()))); " +
            "rest = L.list_our_browsers(); " +
            "print('left: ' + str(len(rest)))"
    & $py -c $code
}

Write-Output "==== stop-slice ===="
if (-not $BrowsersOnly) {
    Stop-Listeners -Port $bindPort
}
if ($Browsers -or $BrowsersOnly) {
    Write-Output "---- closing browser windows we started ----"
    Close-OurBrowsers
}
Write-Output "==== done ===="
