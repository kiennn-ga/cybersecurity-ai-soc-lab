# Writes the weekly disk space report as an HTML page under ProgramData. The page header
# logo is kept inline as a base64 PNG and written next to the page; the script only reads
# disk sizes and writes these two files.
param(
    [string]$ReportDir = (Join-Path $env:ProgramData 'OpsReports\disk')
)

New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null
$logo = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=='
[IO.File]::WriteAllBytes((Join-Path $ReportDir 'logo.png'), [Convert]::FromBase64String($logo))
$rows = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    '<tr><td>{0}</td><td>{1:N1}</td><td>{2:N1}</td></tr>' -f $_.DeviceID, ($_.Size / 1GB), ($_.FreeSpace / 1GB)
}
$page = @(
    '<html><body><img src="logo.png" alt="logo"><h1>Disk space</h1>',
    '<table><tr><th>Drive</th><th>Size (GB)</th><th>Free (GB)</th></tr>'
) + $rows + @('</table></body></html>')
Set-Content -Path (Join-Path $ReportDir 'disk-space.html') -Value $page -Encoding UTF8
Write-Output "Report: $(Join-Path $ReportDir 'disk-space.html')"
