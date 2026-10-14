# Common helpers for attack scripts chạy TRÊN VM Windows – LAB ONLY
# Dùng: . "$PSScriptRoot\..\_common.ps1"
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ─── GUARD: chỉ chạy trên đúng các VM lab ────────────────────
# Kịch bản như credential dumping hay persistence chạy trực tiếp trên máy hiện tại,
# nên phải từ chối nếu không phải VM lab (ví dụ lỡ chạy trên máy host).
$script:AllowedHosts = @('WIN10-CLIENT', 'DC-SERVER')
if ($env:COMPUTERNAME -notin $script:AllowedHosts) {
    throw "REFUSING: '$($env:COMPUTERNAME)' không phải VM lab ($($script:AllowedHosts -join ', ')). Script này chỉ dùng cho lab cô lập."
}

$script:LabLogDir = if ($env:LAB_LOG_DIR) { $env:LAB_LOG_DIR } else { Join-Path $PSScriptRoot 'logs' }
New-Item -ItemType Directory -Force -Path $script:LabLogDir | Out-Null

function Write-LabLog {
    param([string]$Message)
    $line = "[{0}] {1}" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $Message
    Write-Host $line
    Add-Content -Path (Join-Path $script:LabLogDir 'attacks.log') -Value $line
}

function Show-LabBanner {
    param([string]$Title)
    Write-Host ('=' * 56)
    Write-Host "  $Title"
    Write-Host "  Host: $($env:COMPUTERNAME)"
    Write-Host "  Thời gian: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host ('=' * 56)
}
