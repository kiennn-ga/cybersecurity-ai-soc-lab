<#
.NOTES
    DUOC DOT-SOURCE boi run.ps1. KHONG chay truc tiep file nay.
    Chay truc tiep chi dinh nghia ham, khong thuc thi gi.
#>

function Invoke-BaseVariant {
    [CmdletBinding()]
    param()

    Write-LabLog "Variant base: bat dau"

    # Ca doi chung: chay dung hanh dong chung cua ba variant kia (spawn powershell.exe
    # con chay mot lenh marker T1059.001), nhung o dang -Command TRON:
    # KHONG -EncodedCommand, KHONG tai/IEX, KHONG obfuscation.
    # Lenh goc lay tu encoded_command.ps1 ($payload truoc khi base64).
    $payload = 'Write-Host "T1059.001 base marker"'

    $p = Start-Process -FilePath "powershell.exe" `
        -ArgumentList "-NoProfile","-Command",$payload `
        -PassThru -Wait -WindowStyle Hidden

    Write-LabLog "Sub-process exit code: $($p.ExitCode)"
    Write-Host "[base] Xong. Mong doi: EID 4104 + EID 1 (CommandLine -Command tron, khong encode)." -ForegroundColor Green
}
