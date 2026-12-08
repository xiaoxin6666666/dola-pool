# run-slice.ps1 -- one-click launcher for the vertical slice
# ASCII only on purpose (Chinese in .ps1 can break PowerShell 5.1)
# Usage:
#   .\run-slice.ps1              normal: build venv, install deps, start server
#   .\run-slice.ps1 -CheckOnly   only check the environment (python/venv/browser)
param([switch]$CheckOnly)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

# ---- keep EVERYTHING inside the workspace (do not write to C:) ----
$env:PLAYWRIGHT_BROWSERS_PATH = Join-Path $PSScriptRoot ".browsers"
$env:PIP_CACHE_DIR            = Join-Path $PSScriptRoot ".pip-cache"
$env:TEMP                     = Join-Path $PSScriptRoot ".tmp"
$env:TMP                      = $env:TEMP
foreach ($d in @($env:PLAYWRIGHT_BROWSERS_PATH, $env:PIP_CACHE_DIR, $env:TEMP)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}
Write-Host "[env] browsers -> $env:PLAYWRIGHT_BROWSERS_PATH"
Write-Host "[env] pip cache -> $env:PIP_CACHE_DIR"

# ---- Google flags the bundled Chromium as an insecure browser: prefer real Chrome/Edge ----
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
    Write-Host "[env] browser  -> $env:SLICE_BROWSER_PATH"
} else {
    Write-Host "[env] browser  -> BUNDLED CHROMIUM (Google will reject it!)"
}

# ---- pick a Python 3.10+ ----
# Do NOT rely on the `py` launcher alone: on some machines (notably Windows
# Server with the new Python Install Manager) `py -3.13` reports
# "No runtime installed that matches 3.13" even though python.org's 3.13
# is installed. So probe: py launcher -> PATH -> common install dirs.
function Get-PyVer($exe, $extra) {
    try {
        $out = & $exe @extra -c "import sys;print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) {
            return ($out | Select-Object -First 1).ToString().Trim()
        }
    } catch { }
    return ""
}

$PY = $null
$PYARG = @()
$PYVER = ""

# 1) py launcher
foreach ($v in @("-3.13", "-3.12", "-3.11", "-3.10")) {
    $ver = Get-PyVer "py" @($v)
    if ($ver -and ([version]$ver -ge [version]"3.10")) {
        $PY = "py"; $PYARG = @($v); $PYVER = $ver; break
    }
}

# 2) python on PATH
if (-not $PY) {
    foreach ($name in @("python", "python3", "python3.13", "python3.12")) {
        $c = Get-Command $name -ErrorAction SilentlyContinue
        if (-not $c) { continue }
        $ver = Get-PyVer $c.Source @()
        if ($ver -and ([version]$ver -ge [version]"3.10")) {
            $PY = $c.Source; $PYARG = @(); $PYVER = $ver; break
        }
    }
}

# 3) common install locations
if (-not $PY) {
    $globs = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python3*\python.exe"),
        (Join-Path $env:ProgramFiles "Python3*\python.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Python3*\python.exe"),
        "C:\Python3*\python.exe",
        "C:\Python*\python.exe"
    )
    foreach ($g in $globs) {
        $hits = Get-ChildItem -Path $g -ErrorAction SilentlyContinue |
                Sort-Object FullName -Descending
        foreach ($h in $hits) {
            $ver = Get-PyVer $h.FullName @()
            if ($ver -and ([version]$ver -ge [version]"3.10")) {
                $PY = $h.FullName; $PYARG = @(); $PYVER = $ver; break
            }
        }
        if ($PY) { break }
    }
}

if (-not $PY) {
    Write-Host "ERROR: no Python 3.10+ found."
    Write-Host "       Looked at: py launcher, PATH, and the usual install dirs"
    Write-Host "       (%LOCALAPPDATA%\Programs\Python, C:\Program Files\Python*, C:\Python*)."
    Write-Host "       Install 3.13 from https://www.python.org/downloads/ (tick 'Add to PATH') and retry."
    return
}
Write-Host "[0/4] using python $PY $($PYARG -join ' ')  (reported $PYVER)"

# ---- venv ----
if (-not (Test-Path ".venv")) {
    Write-Host "[1/4] creating virtual env ..."
    & $PY @PYARG -m venv .venv
    if (-not (Test-Path ".\.venv\Scripts\python.exe")) {
        Write-Host "ERROR: venv creation failed (no .venv\Scripts\python.exe)."
        return
    }
} else {
    Write-Host "[1/4] reusing existing .venv"
}

$VENVPY = ".\.venv\Scripts\python.exe"

Write-Host "[2/4] installing python deps ..."
& $VENVPY -m pip install --upgrade pip
# ★ 先把依赖装上；失败就用国内镜像再试一次
#   （实测：本机直接走 PyPI 会 SSL: UNEXPECTED_EOF，装不上 python-multipart
#     就会直接阻止带 Form 的视频接口启动。镜像兜底能救回来。）
& $VENVPY -m pip install -r "app\requirements.txt"
if ($LASTEXITCODE -ne 0) {
    Write-Host "      PyPI 连不上，换国内镜像重试 ..."
    & $VENVPY -m pip install -r "app\requirements.txt" `
        -i https://pypi.tuna.tsinghua.edu.cn/simple `
        --trusted-host pypi.tuna.tsinghua.edu.cn
}
if ($LASTEXITCODE -ne 0) {
    Write-Host "      依赖还是没装全 —— 后面缺包会报错，先解决网络/镜像"
}

# ---- 3/4 chromium engine ----
# We only use the SYSTEM real Chrome/Edge via CDP, so Playwright's bundled
# Chromium is NOT needed (Google flags it as an insecure browser anyway).
# Skip the ~700MB download when a real browser is present.
if ($env:SLICE_BROWSER_PATH) {
    Write-Host "[3/4] real browser found -> skip patchright chromium download"
    Write-Host "      $env:SLICE_BROWSER_PATH"
} elseif (Test-Path ".\.venv\Scripts\patchright.exe") {
    Write-Host "[3/4] no real browser found; installing chromium for patchright ..."
    & ".\.venv\Scripts\patchright.exe" install chromium
} else {
    Write-Host "[3/4] no real browser found; installing chromium via playwright ..."
    & $VENVPY -m pip install playwright
    & ".\.venv\Scripts\playwright.exe" install chromium
}

if ($CheckOnly) {
    Write-Host ""
    Write-Host "[check-only] environment looks OK. Server NOT started."
    Write-Host "             python : $PY $($PYARG -join ' ')"
    Write-Host "             venv   : $VENVPY"
    Write-Host "             browser: $env:SLICE_BROWSER_PATH"
    Write-Host ""
    Write-Host "Now run:  powershell -NoProfile -ExecutionPolicy Bypass -File restart-slice.ps1"
    return
}

Write-Host ""
Write-Host "[4/4] starting server -> http://127.0.0.1:8010"
Write-Host "      press Ctrl+C to stop"
Write-Host ""
& $VENVPY -m uvicorn main:app --host 127.0.0.1 --port 8010 --app-dir app
