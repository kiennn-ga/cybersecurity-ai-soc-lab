<#
.NOTES
    ĐƯỢC DOT-SOURCE bởi run.ps1. KHÔNG chạy trực tiếp file này.
#>
function Invoke-RegistryRunKeyVariant {
    [CmdletBinding()]
    param()

    Write-LabLog "Variant registry_run_key: bắt đầu"

    $keyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    $valueName = "LabT1547Marker"
    # Payload benign: chỉ ghi marker, không thực thi gì nguy hại khi khởi động.
    $valueData = "cmd.exe /c echo T1547.001 marker"

    Write-LabLog "Ghi registry run key: $keyPath\$valueName"
    Set-ItemProperty -Path $keyPath -Name $valueName -Value $valueData -Force

    Write-Host "[registry_run_key] Xong. Mong đợi: Sysmon EID 13 (RegistryEvent)." -ForegroundColor Green
}
