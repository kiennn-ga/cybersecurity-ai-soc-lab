<#
.SYNOPSIS
    Orchestrator cho T1059.001 - Suspicious PowerShell.
.DESCRIPTION
    Dot-source guard (_common.ps1) + 3 ham bien the, dispatch theo -Variant.
    Cac file trong variants\ chi dinh nghia ham - khong tu chay.
#>
[CmdletBinding()]
param(
    [ValidateSet('encoded_command','download_cradle','obfuscated','all')]
    [string]$Variant = 'all',

    # Mac dinh tro HTTP server lab qua WSL2 NAT (xem README). Doi neu mang lab cua ban khac.
    [string]$CradleUrl = 'http://192.168.100.1:8080/sample_payload.ps1'
)

# --- Guard + logging ---
. "$PSScriptRoot\..\_common.ps1"

# --- Nap ham cua cac bien the (chi dinh nghia ham, khong chay) ---
. "$PSScriptRoot\variants\encoded_command.ps1"
. "$PSScriptRoot\variants\download_cradle.ps1"
. "$PSScriptRoot\variants\obfuscated.ps1"

Show-LabBanner "T1059.001 - Suspicious PowerShell (orchestrator)"

$variants = if ($Variant -eq 'all') {
    @('encoded_command','download_cradle','obfuscated')
} else {
    @($Variant)
}

Write-LabLog "Bien the se chay: $($variants -join ', ')"

foreach ($v in $variants) {
    Write-LabLog "=== Bat dau bien the: $v ==="
    try {
        switch ($v) {
            'encoded_command' { Invoke-EncodedCommandVariant }
            'download_cradle' { Invoke-DownloadCradleVariant -CradleUrl $CradleUrl }
            'obfuscated'      { Invoke-ObfuscatedVariant }
        }
        Write-LabLog "=== Xong bien the: $v ==="
    }
    catch {
        Write-LabLog "LOI o bien the ${v}: $($_.Exception.Message)"
        Write-Host "[!] Bien the $v loi: $($_.Exception.Message)" -ForegroundColor Red
    }
}

Write-LabLog "Ket thuc orchestrator."
Write-Host ""
Write-Host "Kiem tra Splunk:" -ForegroundColor Cyan
Write-Host "  index=windows_powershell host=$env:COMPUTERNAME EventCode=4104" -ForegroundColor Cyan
Write-Host "  | search ScriptBlockText=`"*T1059.001*`"" -ForegroundColor Cyan
