# After this morning's password change, the logon script still maps the department share with
# the old password and retries a few times. The user then reconnects and types the new password
# at the prompt; the new password is never stored here.
param(
    [Parameter(Mandatory)][string]$Server,
    [Parameter(Mandatory)][string]$UserName,
    [string]$Share = 'Dept',
    [string]$OldPassword = 'Spring2026!',
    [int]$Attempts = 6,
    [int]$DelaySeconds = 10
)

$root = "\\$Server\$Share"
for ($i = 1; $i -le $Attempts; $i++) {
    & net.exe use $root $OldPassword "/user:$UserName" | Out-Null
    if ($LASTEXITCODE -eq 0) {
        & net.exe use $root /delete /y | Out-Null
        throw "The old password was accepted; the account password must differ from -OldPassword."
    }
    Write-Output "logon script attempt ${i}: refused (exit $LASTEXITCODE)"
    Start-Sleep -Seconds $DelaySeconds
}

# net use prompts for the password when it is given as *.
& net.exe use $root * "/user:$UserName"
if ($LASTEXITCODE -ne 0) { throw "Reconnecting with the new password failed (exit $LASTEXITCODE)." }
Get-ChildItem $root | Select-Object -First 3 | Format-Table Name, LastWriteTime
& net.exe use $root /delete /y | Out-Null
