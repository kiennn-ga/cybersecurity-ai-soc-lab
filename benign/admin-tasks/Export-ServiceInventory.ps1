# Exports automatic-start services that are not running, for the weekly operations report.
# The query is handed to a child shell with -EncodedCommand so its quotes survive intact.
param(
    [string]$OutFile = (Join-Path $env:ProgramData ("OpsReports\services-{0}.csv" -f (Get-Date -Format yyyyMMdd)))
)

New-Item -ItemType Directory -Force -Path (Split-Path $OutFile) | Out-Null
$query = "Get-CimInstance Win32_Service -Filter `"StartMode='Auto' AND State<>'Running'`" | " +
         "Select-Object Name, DisplayName, State, StartName | " +
         "Export-Csv -NoTypeInformation -Encoding UTF8 -Path '$OutFile'"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($query))
& powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded
Write-Output "Service report: $OutFile"
