<#
.NOTES
    DUOC DOT-SOURCE boi run.ps1. KHONG chay truc tiep file nay.
#>

function Invoke-ObfuscatedVariant {
    [CmdletBinding()]
    param()

    Write-LabLog "Variant obfuscated: bat dau"

    # Xay "IEX" va "DownloadString" tu char code - tranh literal don gian
    $iex = -join [char[]](0x49,0x45,0x58)                                  # IEX
    $dl  = -join [char[]](0x44,0x6F,0x77,0x6E,0x6C,0x6F,0x61,0x64,
                          0x53,0x74,0x72,0x69,0x6E,0x67)                   # DownloadString

    Write-LabLog "Build xong: IEX='$iex', DownloadString='$dl'"

    # ScriptBlock chi chua Write-Host marker (de chac chan sinh 4104)
    $script = "Write-Host 'T1059.001 obfuscated marker'; `$null = '$iex'; `$null = '$dl'"

    $enc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($script))
    $p = Start-Process -FilePath "powershell.exe" `
        -ArgumentList "-NoProfile","-EncodedCommand",$enc `
        -PassThru -Wait -WindowStyle Hidden

    Write-LabLog "Sub-process exit code: $($p.ExitCode)"
    Write-Host "[obfuscated] Xong. Mong doi: EID 4104 voi marker 'obfuscated'." -ForegroundColor Green
}
