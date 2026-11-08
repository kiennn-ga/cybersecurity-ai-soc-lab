# Mô phỏng đăng nhập hợp lệ trong giờ hành chính.
# Dùng để Splunk có dữ liệu "logon bình thường" đối chiếu với brute force.
. "$PSScriptRoot\..\attacks\_common.ps1"
Show-LabBanner "Benign - normal logons"

Write-LabLog "Mô phỏng đăng nhập hợp lệ cho user hiện tại: $env:USERNAME"
# Một logon interactive hợp lệ đã tự sinh Event 4624 khi script này chạy trong phiên đã đăng nhập.
# Nếu cần thêm mẫu, lặp lại runas với tài khoản thử nghiệm (không ghi mật khẩu vào đây):
#   runas /user:<tài khoản thử nghiệm> "cmd /c exit"
Write-LabLog "Hoàn tất."
