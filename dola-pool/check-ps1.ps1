# check-ps1.ps1 -- ASCII only
# Syntax-check every .ps1 in this folder (PowerShell 5.1 parser).
# Chinese anywhere in a .ps1 can break PS 5.1, so this also acts as an
# "is it ASCII-only" guard.
$ErrorActionPreference = "Continue"
Set-Location -LiteralPath $PSScriptRoot

$bad = 0
Get-ChildItem -Filter *.ps1 | Sort-Object Name | ForEach-Object {
    $name = $_.Name
    try {
        $null = [ScriptBlock]::Create((Get-Content -Raw -LiteralPath $_.FullName))
        $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
        $nonAscii = 0
        foreach ($b in $bytes) { if ($b -gt 127) { $nonAscii++ } }
        if ($nonAscii -gt 0) {
            Write-Output ("WARN  " + $name + "  (non-ASCII bytes: " + $nonAscii + ")")
        } else {
            Write-Output ("PASS  " + $name)
        }
    } catch {
        $bad++
        Write-Output ("FAIL  " + $name + "  -> " + $_.Exception.Message)
    }
}
Write-Output ("---- syntax failures: " + $bad)