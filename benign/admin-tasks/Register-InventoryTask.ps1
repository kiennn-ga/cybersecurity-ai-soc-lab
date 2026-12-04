# Installs the nightly inventory task of the asset management agent, as its installer does.
param(
    [string]$AgentDir = (Join-Path $env:ProgramData 'AssetAgent')
)

New-Item -ItemType Directory -Force -Path $AgentDir | Out-Null
$collector = Join-Path $AgentDir 'collect.ps1'
Set-Content -Path $collector -Encoding UTF8 -Value @(
    "Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, LastBootUpTime |",
    "    Export-Csv -NoTypeInformation -Path '$AgentDir\inventory.csv'"
)
& schtasks.exe /create /tn "AssetAgent\NightlyInventory" /tr "powershell.exe -NoProfile -File `"$collector`"" /sc daily /st 02:30 /ru SYSTEM /rl HIGHEST /f
