# Installs the proxy auto-config refresh tool of the network team: refresh-pac.cmd in Program
# Files fetches proxy.pac from the internal portal into ProgramData. The file is a text
# config read by the browser; it is not run.
param(
    [string]$PackageDir = (Join-Path $env:ProgramFiles 'NetTools'),
    [string]$PacDir = (Join-Path $env:ProgramData 'NetTools'),
    [string]$PacUrl = 'http://192.168.53.1:8000/proxy/proxy.pac'
)

New-Item -ItemType Directory -Force -Path $PackageDir | Out-Null
$tool = Join-Path $PackageDir 'refresh-pac.cmd'
Set-Content -Path $tool -Encoding ASCII -Value @(
    '@echo off',
    "if not exist `"$PacDir`" mkdir `"$PacDir`"",
    "powershell.exe -NoProfile -Command `"Invoke-WebRequest -Uri '$PacUrl' -OutFile '$PacDir\proxy.pac' -UseBasicParsing -TimeoutSec 10`""
)
& cmd.exe /c "`"$tool`""
