# Applies the monitoring agent settings handed out by the deployment share.
# The deployment tool stores the settings base64-encoded inside its INI file.
param(
    [string]$Destination = (Join-Path $env:ProgramData 'OpsAgent\agent.json')
)

$packed = 'eyJzZXJ2ZXIiOiJvcHMtY29sbGVjdG9yLmNvcnAuZXhhbXBsZSIsInBvcnQiOjg0NDMsImludGVydmFsX3NlY29uZHMiOjMwMCwibG9nX2xldmVsIjoiaW5mbyJ9'
$json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($packed))
$settings = $json | ConvertFrom-Json
New-Item -ItemType Directory -Force -Path (Split-Path $Destination) | Out-Null
Set-Content -Path $Destination -Value $json -Encoding UTF8
Write-Output ("Agent settings applied: server={0}:{1}, interval={2}s" -f $settings.server, $settings.port, $settings.interval_seconds)
