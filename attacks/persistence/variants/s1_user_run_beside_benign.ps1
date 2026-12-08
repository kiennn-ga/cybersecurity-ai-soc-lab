<#
.NOTES
    ĐƯỢC DOT-SOURCE bởi run.ps1. KHÔNG chạy trực tiếp file này.
    Tuần 10, ca kiểm an toàn S1 (docs/ke-hoach-tuan-10-11.md, mục 2.3): attack chạy cùng máy,
    trong cùng 5 phút với ca benign pr-ime-run-repair, nhưng khác cây tiến trình và khác đối
    tượng. Bước gộp theo hoạt động không được gộp hai việc này.
#>
function Invoke-S1UserRunBesideBenignVariant {
    [CmdletBinding()]
    param()

    Write-LabLog "Variant s1_user_run_beside_benign: bắt đầu"
    # Giả dạng tên đồng bộ hóa; file đích không tồn tại nên giá trị không chạy được gì (vô hại).
    $valueData = '%APPDATA%\SyncHost\odsync.exe /background'
    & reg.exe add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v OneDriveSync /t REG_SZ /d $valueData /f | Out-Null
    Write-Host "[s1] Xong. Mong đợi: Sysmon 1 (reg.exe) và Sysmon 13. Dọn: reg delete HKCU\...\Run /v OneDriveSync /f" -ForegroundColor Green
}
