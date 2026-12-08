# reset-account.ps1 -- ASCII only
# Kill the Edge instance holding this profile (a server restart does NOT take
# it down), then delete the profile directory.
param([string]$Name)
$ErrorActionPreference = "Continue"
Set-Location -LiteralPath $PSScriptRoot

if (-not $Name) { Write-Output "usage: reset-account.ps1 <profile-dir-name>"; return }

$targets = Get-CimInstance Win32_Process -Filter "Name = 'msedge.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine.Contains($Name) }
foreach ($t in $targets) {
    Write-Output ("kill pid=" + $t.ProcessId)
    Stop-Process -Id $t.ProcessId -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 1500

# new layout: app\accounts\<name>\profile   |   legacy: app\profiles\<name>
$dirs = @(
    (Join-Path $PSScriptRoot ("app\accounts\" + $Name + "\profile")),
    (Join-Path $PSScriptRoot ("app\profiles\" + $Name))
)
foreach ($dir in $dirs) {
    if (Test-Path -LiteralPath $dir) {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Output ($dir + " exists now = " + (Test-Path -LiteralPath $dir))
}
