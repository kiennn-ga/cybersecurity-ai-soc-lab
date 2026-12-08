# Runs the input method repair package: repair.cmd in Program Files restores the machine-wide
# Run value that starts the built-in text input service (ctfmon.exe in System32).
param(
    [string]$PackageDir = (Join-Path $env:ProgramFiles 'InputFix')
)

New-Item -ItemType Directory -Force -Path $PackageDir | Out-Null
$repair = Join-Path $PackageDir 'repair.cmd'
Set-Content -Path $repair -Encoding ASCII -Value @(
    '@echo off',
    'reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v ctfmon /t REG_SZ /d "%SystemRoot%\System32\ctfmon.exe" /f'
)
& cmd.exe /c "`"$repair`""
