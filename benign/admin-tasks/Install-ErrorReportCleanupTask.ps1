# Installs the disk cleanup package: setup.cmd in Program Files registers a weekly task that
# runs the built-in cleanmgr.exe with a saved profile. No script is run by the task.
param(
    [string]$PackageDir = (Join-Path $env:ProgramFiles 'WerCleanup')
)

New-Item -ItemType Directory -Force -Path $PackageDir | Out-Null
$setup = Join-Path $PackageDir 'setup.cmd'
Set-Content -Path $setup -Encoding ASCII -Value @(
    '@echo off',
    'schtasks.exe /create /tn "WerCleanup\Weekly" /tr "%SystemRoot%\System32\cleanmgr.exe /sagerun:7" /sc weekly /d SUN /st 04:00 /ru SYSTEM /f'
)
& cmd.exe /c "`"$setup`""
