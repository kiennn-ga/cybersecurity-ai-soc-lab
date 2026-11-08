# Windows HOST only: serves one reviewed lab payload, not the repository.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -in @('WIN10-CLIENT','DC-SERVER')) { throw 'Run on Windows HOST, not a VM.' }
if (-not (Get-NetIPAddress -AddressFamily IPv4 -IPAddress '192.168.53.1' -ErrorAction SilentlyContinue)) { throw 'Lab address 192.168.53.1 is not assigned to this host.' }
$path=Join-Path $PSScriptRoot 'payloads\sample_payload.ps1'
$bytes=[IO.File]::ReadAllBytes($path)
$logDir=Join-Path $PSScriptRoot '..\logs'
New-Item -ItemType Directory -Force $logDir | Out-Null
$logPath=Join-Path $logDir ('http-' + [guid]::NewGuid().ToString('N') + '.log')
$listener=New-Object Net.HttpListener
$listener.Prefixes.Add('http://192.168.53.1:8080/')
try {
    $listener.Start()
    "START $([DateTime]::UtcNow.ToString('o')) host=$env:COMPUTERNAME payload=$path sha256=$((Get-FileHash $path).Hash) evidence=$logPath" | Tee-Object -FilePath $logPath -Append
    Write-Host 'Foreground server. Stop with Ctrl+C in this window.'
    while ($listener.IsListening) {
        $context=$listener.GetContext()
        try {
            $allowed=$context.Request.RemoteEndPoint.Address.ToString() -eq '192.168.53.20'
            if (-not $allowed) { $context.Response.StatusCode=403 }
            elseif ($context.Request.HttpMethod -ne 'GET' -or $context.Request.RawUrl -cne '/sample_payload.ps1') { $context.Response.StatusCode=404 }
            else {
                $context.Response.ContentType='text/plain; charset=utf-8'
                $context.Response.ContentLength64=$bytes.Length
                $context.Response.OutputStream.Write($bytes,0,$bytes.Length)
            }
            "$([DateTime]::UtcNow.ToString('o')) peer=$($context.Request.RemoteEndPoint) method=$($context.Request.HttpMethod) path=$($context.Request.RawUrl) status=$($context.Response.StatusCode)" | Tee-Object -FilePath $logPath -Append
        } finally { $context.Response.Close() }
    }
} finally {
    $listener.Close()
    "END $([DateTime]::UtcNow.ToString('o'))" | Add-Content $logPath
}
