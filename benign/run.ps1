<#
.SYNOPSIS
    Orchestrator tiện lợi cho benign/ – chạy 1 hoặc cả 3 script hoạt động bình thường.
.DESCRIPTION
    Khác với attacks/*/run.ps1 (dispatch hàm trong variants/), 3 script ở đây
    TỰ CHẠY ngay khi được gọi (mỗi file tự dot-source _common.ps1 và thực thi),
    nên orchestrator này chỉ gọi từng file bằng toán tử & (không dot-source),
    và mỗi script vẫn chạy được độc lập nếu bạn gọi trực tiếp.
#>
[CmdletBinding()]
param(
    [ValidateSet('normal_logons', 'admin_powershell', 'scheduled_tasks', 'all')]
    [string]$Variant = 'all'
)

$scripts = @{
    'normal_logons'    = "$PSScriptRoot\normal_logons.ps1"
    'admin_powershell' = "$PSScriptRoot\admin_powershell.ps1"
    'scheduled_tasks'  = "$PSScriptRoot\scheduled_tasks.ps1"
}

$toRun = if ($Variant -eq 'all') { $scripts.Keys } else { @($Variant) }

foreach ($name in $toRun) {
    Write-Host "=== Chạy benign: $name ===" -ForegroundColor Cyan
    & $scripts[$name]
}

Write-Host ""
Write-Host "Dùng kết quả này để tinh chỉnh SPL (tuần 4) — xem docs/evaluation.md." -ForegroundColor Cyan
