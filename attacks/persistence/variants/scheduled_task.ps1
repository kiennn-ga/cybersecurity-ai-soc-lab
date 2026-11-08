<#
.NOTES
    ĐƯỢC DOT-SOURCE bởi run.ps1. KHÔNG chạy trực tiếp file này.
#>
function Invoke-ScheduledTaskVariant {
    [CmdletBinding()]
    param()

    Write-LabLog "Variant scheduled_task: bắt đầu"

    $taskName = "LabT1053Marker"
    # Payload benign: chỉ ghi marker.
    $action  = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c echo T1053.005 marker"
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(30)

    Write-LabLog "Tạo scheduled task: $taskName"
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Force | Out-Null

    Write-Host "[scheduled_task] Tao task xong. Kiem Security 4698 neu audit bat; Register-ScheduledTask khong goi schtasks.exe." -ForegroundColor Green
}
