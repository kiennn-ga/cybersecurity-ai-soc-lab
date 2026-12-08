# Installs the time fix package: setup.cmd in Program Files registers an hourly task that
# asks the built-in w32tm.exe to resynchronise the clock. No script is run by the task.
param(
    [string]$PackageDir = (Join-Path $env:ProgramFiles 'TimeFix')
)

New-Item -ItemType Directory -Force -Path $PackageDir | Out-Null
$setup = Join-Path $PackageDir 'setup.cmd'
Set-Content -Path $setup -Encoding ASCII -Value @(
    '@echo off',
    'schtasks.exe /create /tn "TimeFix\HourlyResync" /tr "%SystemRoot%\System32\w32tm.exe /resync /nowait" /sc hourly /ru SYSTEM /f'
)
& cmd.exe /c "`"$setup`""
