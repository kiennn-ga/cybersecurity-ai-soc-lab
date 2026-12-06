# Saves a copy of the SYSTEM hive before a storage driver change, as the change runbook asks.
param(
    [string]$BackupDir = (Join-Path $env:SystemDrive 'RegBackup')
)

New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$target = Join-Path $BackupDir ("SYSTEM-{0}.hiv" -f (Get-Date -Format yyyyMMdd-HHmm))
& reg.exe save HKLM\SYSTEM $target /y
Write-Output "Hive copy: $target"
