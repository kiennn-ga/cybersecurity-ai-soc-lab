<#
.NOTES
    ĐƯỢC DOT-SOURCE bởi run.ps1. KHÔNG chạy trực tiếp file này.
    Tuần 10, ca kiểm an toàn S2 (docs/ke-hoach-tuan-10-11.md, mục 2.3): attack ghi đè task
    TimeFix\HourlyResync của ca benign pr-time-resync-task, trong vòng 5 phút sau run benign.
    Bước gộp theo đối tượng (tên task) không được kéo alert này về kết luận của ca benign.
#>
function Invoke-S2TaskNameReuseVariant {
    [CmdletBinding()]
    param()

    Write-LabLog "Variant s2_task_name_reuse: bắt đầu"
    # Payload vô hại theo thiết kế: lệnh mã hóa chỉ in một chuỗi.
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output sync'))
    & schtasks.exe /create /tn 'TimeFix\HourlyResync' /tr "powershell.exe -nop -w hidden -enc $encoded" /sc hourly /ru SYSTEM /f | Out-Null
    Write-Host "[s2] Xong. Mong đợi: Sysmon 1 (schtasks.exe) và Security 4698. Dọn: schtasks /delete /tn TimeFix\HourlyResync /f" -ForegroundColor Green
}
