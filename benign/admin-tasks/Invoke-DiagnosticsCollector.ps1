# Runs the network diagnostics collector that the configuration backup package installs under
# Program Files. The package script is unsigned, so the vendor's instructions start it with a
# process-scoped execution policy. It only writes a text report under ProgramData.
param(
    [string]$PackageDir = (Join-Path $env:ProgramFiles 'ConfigBackup'),
    [string]$ReportDir = (Join-Path $env:ProgramData 'ConfigBackup\diag')
)

New-Item -ItemType Directory -Force -Path $PackageDir, $ReportDir | Out-Null
$collector = Join-Path $PackageDir 'Collect-NetworkDiag.ps1'
Set-Content -Path $collector -Encoding UTF8 -Value @(
    "`$out = Join-Path '$ReportDir' ('netdiag-{0}.txt' -f (Get-Date -Format yyyyMMdd-HHmm))",
    "ipconfig /all | Out-File -FilePath `$out -Encoding UTF8",
    "Get-NetRoute -AddressFamily IPv4 | Format-Table -AutoSize | Out-File -FilePath `$out -Append -Encoding UTF8",
    "Write-Output `"Report: `$out`""
)
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector
