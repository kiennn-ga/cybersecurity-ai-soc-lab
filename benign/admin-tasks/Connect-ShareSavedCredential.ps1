# Reconnects the department share with the credential saved before last month's password
# change, retrying the way the logon script does. Every attempt is refused.
param(
    [Parameter(Mandatory)][string]$Server,
    [Parameter(Mandatory)][string]$UserName,
    [string]$Share = 'SYSVOL',
    [int]$Attempts = 6,
    [int]$DelaySeconds = 5
)

$saved = New-Object System.Management.Automation.PSCredential($UserName, (ConvertTo-SecureString 'Autumn2026!' -AsPlainText -Force))
for ($i = 1; $i -le $Attempts; $i++) {
    try {
        New-PSDrive -Name DeptShare -PSProvider FileSystem -Root "\\$Server\$Share" -Credential $saved -ErrorAction Stop | Out-Null
        Write-Output "attempt ${i}: connected"
        Remove-PSDrive -Name DeptShare
        break
    } catch {
        Write-Output "attempt ${i}: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $DelaySeconds
}
