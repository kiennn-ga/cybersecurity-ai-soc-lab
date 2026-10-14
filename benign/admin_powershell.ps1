# Mô phỏng lệnh PowerShell quản trị hợp lệ, cố ý có vài điểm giống kịch bản
# powershell/ (T1059.001) để kiểm tra SPL có phân biệt được bối cảnh hợp lệ hay không.
. "$PSScriptRoot\..\attacks\_common.ps1"
Show-LabBanner "Benign – admin powershell"

Write-LabLog "Chạy lệnh quản trị hợp lệ (liệt kê dịch vụ, không thay đổi hệ thống)"
Get-Service | Where-Object Status -eq 'Running' | Select-Object -First 5 | Out-Null

Write-LabLog "Chạy lệnh có -Command (không mã hóa, không làm rối) để đối chứng với biến thể encoded/obfuscated"
Start-Process -FilePath "powershell.exe" `
    -ArgumentList "-NoProfile", "-Command", "Get-Date" `
    -PassThru -Wait -WindowStyle Hidden | Out-Null

Write-LabLog "Hoàn tất."
