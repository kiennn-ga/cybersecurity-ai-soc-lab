# Unpacks the issuing CA certificate that the PKI team ships base64-encoded in the deployment
# package, checks its thumbprint against the change ticket, and writes the .cer file that the
# group policy distributes. Nothing is imported into a certificate store and nothing is run.
param(
    [string]$Packed = (Join-Path $PSScriptRoot 'data\contoso-issuing-ca-02.b64'),
    [string]$Destination = (Join-Path $env:ProgramData 'PkiDrop\contoso-issuing-ca-02.cer'),
    [string]$ExpectedThumbprint = '03789936C1D04DFB0D958EF87497706325995564'
)

$der = [Convert]::FromBase64String((Get-Content -Path $Packed -Raw).Trim())
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $der)
if ($cert.Thumbprint -ne $ExpectedThumbprint) {
    throw "Thumbprint $($cert.Thumbprint) does not match the change ticket ($ExpectedThumbprint)."
}
New-Item -ItemType Directory -Force -Path (Split-Path $Destination) | Out-Null
[IO.File]::WriteAllBytes($Destination, $der)
Write-Output ("Certificate written: {0} (subject {1}, expires {2:yyyy-MM-dd})" -f $Destination, $cert.Subject, $cert.NotAfter)
