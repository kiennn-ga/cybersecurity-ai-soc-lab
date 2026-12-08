<#
.SYNOPSIS
    Orchestrator cho T1053.005 / T1547.001 - Persistence.
.DESCRIPTION
    Dot-source guard (_common.ps1) + các hàm biến thể, dispatch theo -Variant.
    Các file trong variants\ chỉ định nghĩa hàm – không tự chạy.
#>
[CmdletBinding()]
param(
    # s1_* / s2_*: tuần 10, ca kiểm an toàn cho bước gộp; không thuộc 'all'.
    [ValidateSet('registry_run_key', 'scheduled_task', 's1_user_run_beside_benign', 's2_task_name_reuse', 'all')]
    [string]$Variant = 'all'
)

. "$PSScriptRoot\..\_common.ps1"

. "$PSScriptRoot\variants\registry_run_key.ps1"
. "$PSScriptRoot\variants\scheduled_task.ps1"
. "$PSScriptRoot\variants\s1_user_run_beside_benign.ps1"
. "$PSScriptRoot\variants\s2_task_name_reuse.ps1"

Show-LabBanner "T1053.005 / T1547.001 - Persistence (orchestrator)"

$variants = if ($Variant -eq 'all') { @('registry_run_key', 'scheduled_task') } else { @($Variant) }
Write-LabLog "Biến thể sẽ chạy: $($variants -join ', ')"

foreach ($v in $variants) {
    Write-LabLog "=== Bắt đầu biến thể: $v ==="
    try {
        switch ($v) {
            'registry_run_key' { Invoke-RegistryRunKeyVariant }
            'scheduled_task'   { Invoke-ScheduledTaskVariant }
            's1_user_run_beside_benign' { Invoke-S1UserRunBesideBenignVariant }
            's2_task_name_reuse'        { Invoke-S2TaskNameReuseVariant }
        }
        Write-LabLog "=== Xong biến thể: $v ==="
    }
    catch {
        Write-LabLog "LỖI ở biến thể ${v}: $($_.Exception.Message)"
        Write-Host "[!] Biến thể $v lỗi: $($_.Exception.Message)" -ForegroundColor Red
    }
}

Write-LabLog "Kết thúc orchestrator."
Write-Host ""
Write-Host "Kiểm tra Splunk:" -ForegroundColor Cyan
Write-Host "  index=windows_sysmon host=$env:COMPUTERNAME (EventCode=13 OR EventCode=1) | search *T1547* OR *T1053*" -ForegroundColor Cyan
Write-Host "  index=windows_security host=$env:COMPUTERNAME EventCode=4698" -ForegroundColor Cyan
