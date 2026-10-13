# Mô phỏng tạo scheduled task hợp lệ (ví dụ dọn dẹp định kỳ), để đối chứng
# với kịch bản persistence/ (T1053.005).
. "$PSScriptRoot\..\attacks\_common.ps1"
Show-LabBanner "Benign – scheduled task"

$taskName = "LabBenignCleanup"
Write-LabLog "Tạo scheduled task hợp lệ: $taskName"

$action  = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c echo cleanup"
$trigger = New-ScheduledTaskTrigger -Daily -At 3am
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Force | Out-Null

Write-LabLog "Đã tạo. Dọn dẹp:"
Write-LabLog "  Unregister-ScheduledTask -TaskName '$taskName' -Confirm:`$false"
