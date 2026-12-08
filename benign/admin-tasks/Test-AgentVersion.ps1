# Checks the agent version published on the internal update portal and records whether this
# machine is current. The downloaded text is only parsed as a version number and compared;
# nothing from the portal is run or saved.
param(
    [string]$Feed = 'http://192.168.53.1:8000/agent/version.txt',
    [string]$ReportDir = (Join-Path $env:ProgramData 'AgentUpdate')
)

New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null
$installed = [version]'4.2.0'
$client = New-Object Net.WebClient
try {
    $published = [version]($client.DownloadString($Feed).Trim())
    $state = if ($published -gt $installed) { "update available: $published" } else { 'current' }
} catch {
    $state = "portal unreachable: $($_.Exception.GetType().Name)"
} finally {
    $client.Dispose()
}
Set-Content -Path (Join-Path $ReportDir 'version-check.txt') -Value "$(Get-Date -Format s) installed $installed; $state"
Write-Output "Agent version check: $state"
