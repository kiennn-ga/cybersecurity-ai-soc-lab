# Installs the configuration backup package the way its setup script does: setup.cmd lives in
# Program Files and registers a daily task that mirrors the hosts and networks files with the
# built-in robocopy.exe. No script or downloaded file is run by the task.
param(
    [string]$PackageDir = (Join-Path $env:ProgramFiles 'ConfigBackup'),
    [string]$BackupDir = (Join-Path $env:ProgramData 'ConfigBackup\etc')
)

New-Item -ItemType Directory -Force -Path $PackageDir | Out-Null
$setup = Join-Path $PackageDir 'setup.cmd'
$copy = "%SystemRoot%\System32\robocopy.exe %SystemRoot%\System32\drivers\etc $BackupDir hosts networks /R:1 /W:1"
Set-Content -Path $setup -Encoding ASCII -Value @(
    '@echo off',
    "if not exist `"$BackupDir`" mkdir `"$BackupDir`"",
    "schtasks.exe /create /tn `"ConfigBackup\DailyEtcCopy`" /tr `"$copy`" /sc daily /st 03:15 /ru SYSTEM /f"
)
& cmd.exe /c "`"$setup`""
