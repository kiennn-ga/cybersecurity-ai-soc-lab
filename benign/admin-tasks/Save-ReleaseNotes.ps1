# Saves the release notes page of an internal portal to the operations reports folder and
# records its SHA256 for the change ticket. The file is only stored; it is never opened or run.
param(
    [string]$Uri,
    [string]$Destination = (Join-Path $env:ProgramData ("OpsReports\release-notes-{0}.html" -f (Get-Date -Format yyyyMMdd)))
)
if (-not $Uri) { throw "Uri of the release notes page is required." }

New-Item -ItemType Directory -Force -Path (Split-Path $Destination) | Out-Null
$client = New-Object System.Net.WebClient
try {
    $client.DownloadFile($Uri, $Destination)
    $hash = Get-FileHash -Algorithm SHA256 -Path $Destination
    Write-Output ("Saved {0} ({1} bytes), SHA256 {2}" -f $Destination, (Get-Item $Destination).Length, $hash.Hash)
} catch {
    Write-Output "no answer: $($_.Exception.Message)"
} finally {
    $client.Dispose()
}
