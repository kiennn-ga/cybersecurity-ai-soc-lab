<#
.SYNOPSIS
    Runner chung cho các Atomic Red Team test đã chọn (atomic/selected-tests.md).
.DESCRIPTION
    Dùng khi muốn chạy nhanh một hoặc nhiều test mà không qua orchestrator
    riêng của từng kịch bản (ví dụ credential-dumping/run.ps1 đã bọc sẵn
    T1003.001 theo đúng khuôn guard + log của project).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string[]]$TestNumbers,

    [switch]$Cleanup
)

. "$PSScriptRoot\..\_common.ps1"
Show-LabBanner "Atomic Red Team runner"

if (-not (Get-Module -ListAvailable -Name "Invoke-AtomicRedTeam")) {
    throw "REFUSING: chưa cài Atomic Red Team PowerShell module."
}
Import-Module Invoke-AtomicRedTeam -Force

foreach ($t in $TestNumbers) {
    if ($Cleanup) {
        Write-LabLog "Dọn dẹp test $t"
        Invoke-AtomicTest $t -Cleanup
        continue
    }
    Write-LabLog "Kiểm tra prereq test $t"
    Invoke-AtomicTest $t -CheckPrereqs -GetPrereqs
    Write-LabLog "Chạy test $t"
    Invoke-AtomicTest $t
}

Write-LabLog "Hoàn tất."
