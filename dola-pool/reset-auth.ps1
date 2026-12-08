# reset-auth.ps1 -- ASCII only
# Drop the credential file so the next start generates a FRESH random
# password (printed at startup and written to app\auth.txt), then restart.
$ErrorActionPreference = "Continue"
Set-Location -LiteralPath $PSScriptRoot

foreach ($f in @("app\auth.json", "app\auth.txt")) {
    if (Test-Path -LiteralPath $f) {
        Remove-Item -LiteralPath $f -Force
        Write-Output ("removed " + $f)
    }
}

& (Join-Path $PSScriptRoot "restart-slice.ps1")
Write-Output ""
Write-Output "New credentials were generated. See app\auth.txt for the password."
