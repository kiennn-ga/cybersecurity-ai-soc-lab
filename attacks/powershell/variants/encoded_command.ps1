<#
.NOTES
    DUOC DOT-SOURCE boi run.ps1. KHONG chay truc tiep file nay.
    Chay truc tiep chi dinh nghia ham, khong thuc thi gi.
#>

function Invoke-EncodedCommandVariant {
    [CmdletBinding()]
    param()

    Write-LabLog "Variant encoded_command: bat dau"

    # Payload benign: chi ghi marker
    $payload = 'Write-Host "T1059.001 encoded marker"'

    # -EncodedCommand yeu cau UTF-16LE Base64
    $bytes   = [System.Text.Encoding]::Unicode.GetBytes($payload)
    $encoded = [Convert]::ToBase64String($bytes)

    Write-LabLog "Encoded payload length: $($encoded.Length) ky tu"

    $p = Start-Process -FilePath "powershell.exe" `
        -ArgumentList "-NoProfile","-EncodedCommand",$encoded `
        -PassThru -Wait -WindowStyle Hidden

    Write-LabLog "Sub-process exit code: $($p.ExitCode)"
    Write-Host "[encoded_command] Xong. Mong doi: EID 4104 + EID 1 (CommandLine -EncodedCommand)." -ForegroundColor Green
}
