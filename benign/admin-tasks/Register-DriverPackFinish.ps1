# Runs the driver package post-install step: postinstall.cmd in Program Files schedules one
# device rescan with the built-in pnputil.exe at the next logon (a RunOnce value).
param(
    [string]$PackageDir = (Join-Path $env:ProgramFiles 'DriverPack')
)

New-Item -ItemType Directory -Force -Path $PackageDir | Out-Null
$post = Join-Path $PackageDir 'postinstall.cmd'
Set-Content -Path $post -Encoding ASCII -Value @(
    '@echo off',
    'reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /v DriverPackFinish /t REG_SZ /d "%SystemRoot%\System32\pnputil.exe /scan-devices" /f'
)
& cmd.exe /c "`"$post`""
