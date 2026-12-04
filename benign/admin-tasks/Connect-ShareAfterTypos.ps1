# A user opens the department share and mistypes the password several times before
# entering it correctly. The correct password is typed at the prompt, never stored here.
param(
    [Parameter(Mandatory)][string]$Server,
    [Parameter(Mandatory)][string]$UserName,
    [string]$Share = 'SYSVOL',
    [string[]]$Typos = @('Winter2026', 'winter2026!', 'Wintre2026!', 'Winter2062!', 'Wniter2026!'),
    [int]$DelaySeconds = 4
)

$root = "\\$Server\$Share"
foreach ($typo in $Typos) {
    $wrong = New-Object System.Management.Automation.PSCredential($UserName, (ConvertTo-SecureString $typo -AsPlainText -Force))
    try {
        New-PSDrive -Name DeptShare -PSProvider FileSystem -Root $root -Credential $wrong -ErrorAction Stop | Out-Null
        Remove-PSDrive -Name DeptShare
        throw "A typo was accepted; the account password must differ from every entry in -Typos."
    } catch [System.Management.Automation.RuntimeException] {
        if ($_.Exception.Message -like 'A typo was accepted*') { throw }
        Write-Output "refused: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $DelaySeconds
}

$right = Get-Credential -UserName $UserName -Message "Password for $root"
New-PSDrive -Name DeptShare -PSProvider FileSystem -Root $root -Credential $right -ErrorAction Stop | Out-Null
Get-ChildItem DeptShare:\ | Select-Object -First 3 | Format-Table Name, LastWriteTime
Remove-PSDrive -Name DeptShare
