<#
.SYNOPSIS
    Orchestrator cho T1003.001 – Credential Dumping (LSASS Memory).
.DESCRIPTION
    KHÔNG tự viết kỹ thuật truy cập LSASS. Thay vào đó, script này gọi
    Atomic Red Team (framework kiểm thử phát hiện, mã nguồn mở, được
    MITRE/Red Canary duy trì công khai) để chạy đúng test T1003.001 đã
    được cộng đồng kiểm chứng, rồi tự dọn dẹp bằng tham số -Cleanup.
    Xem attacks/atomic/README.md để biết cách cài Atomic Red Team.
#>
[CmdletBinding()]
param(
    [switch]$Cleanup
)

. "$PSScriptRoot\..\_common.ps1"
Show-LabBanner "T1003.001 – Credential Dumping (via Atomic Red Team)"

if (-not (Get-Module -ListAvailable -Name "Invoke-AtomicRedTeam")) {
    throw "REFUSING: chưa cài Atomic Red Team PowerShell module. Xem attacks/atomic/README.md để cài trước."
}
Import-Module Invoke-AtomicRedTeam -Force

$TestNumber = "T1003.001"

if ($Cleanup) {
    Write-LabLog "Dọn dẹp test $TestNumber"
    Invoke-AtomicTest $TestNumber -Cleanup
    Write-LabLog "Hoàn tất dọn dẹp."
    return
}

Write-LabLog "Kiểm tra điều kiện trước (prereq) của test $TestNumber"
Invoke-AtomicTest $TestNumber -CheckPrereqs -GetPrereqs

Write-LabLog "Chạy test $TestNumber"
Invoke-AtomicTest $TestNumber

Write-LabLog "Hoàn tất. Nhớ chạy lại với -Cleanup sau khi đã kiểm tra log trong Splunk."
Write-Host ""
Write-Host "Kiểm tra Splunk:" -ForegroundColor Cyan
Write-Host "  index=windows_sysmon host=$env:COMPUTERNAME EventCode=10 TargetImage=*lsass.exe" -ForegroundColor Cyan
