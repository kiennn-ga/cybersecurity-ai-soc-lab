# DC-SERVER: read-only account/policy snapshot. No policy/account modifications.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('B1','B2')][string]$Purpose,
      [Parameter(Mandatory)][ValidateSet('test_rdp_b1','test_lockout')][string]$Account,
      [Parameter(Mandatory)][string]$OutFile)
. "$PSScriptRoot\..\_common.ps1"
if ($env:COMPUTERNAME -ne 'DC-SERVER') { throw 'Run on DC-SERVER.' }
Import-Module ActiveDirectory
if (($Purpose -eq 'B1' -and $Account -ne 'test_rdp_b1') -or ($Purpose -eq 'B2' -and $Account -ne 'test_lockout')) { throw 'Purpose/account mismatch.' }
$dcs=@(Get-ADDomainController -Filter *)
if ($dcs.Count -ne 1) { throw 'Single-DC lab only: badPwdCount is not replicated. Inspect all DCs before adapting.' }
$dc=$dcs[0].HostName
$u=Get-ADUser -Server $dc -Identity $Account -Properties Enabled,LockedOut,badPwdCount,LastBadPasswordAttempt,PasswordExpired,Description,adminCount,ServicePrincipalName
$groups=@(Get-ADPrincipalGroupMembership -Server $dc -Identity $u | Select-Object -ExpandProperty SamAccountName)
$extra=@($groups | Where-Object { $_ -notin @('Domain Users','Lab-Brute-Force-Targets') })
if ($u.Description -ne 'SOC-LAB-DISPOSABLE' -or $u.adminCount -eq 1 -or @($u.ServicePrincipalName).Count -gt 0 -or $extra.Count -gt 0) { throw 'Dedicated non-admin account required: tag SOC-LAB-DISPOSABLE, no SPNs, groups only Domain Users/Lab-Brute-Force-Targets.' }
$policy=Get-ADUserResultantPasswordPolicy -Server $dc -Identity $u
$source='Resultant PSO'
if ($null -eq $policy) { $policy=Get-ADDefaultDomainPasswordPolicy -Server $dc; $source='Default domain policy' }
$state=[ordered]@{
    SchemaVersion=1; StateId=[guid]::NewGuid().ToString('N'); CheckedAt=[DateTime]::UtcNow.ToString('o');
    Purpose=$Purpose; Account=$Account; Domain='lab.local'; TargetIP='192.168.53.20'; DC=$dc;
    Enabled=[bool]$u.Enabled; LockedOut=[bool]$u.LockedOut; PasswordExpired=[bool]$u.PasswordExpired;
    MaxBadPwdCount=[int]$u.badPwdCount; LastBadPasswordAttempt=$u.LastBadPasswordAttempt;
    Threshold=[int]$policy.LockoutThreshold; PolicySource=$source;
    ObservationWindowSeconds=$policy.LockoutObservationWindow.TotalSeconds;
    DurationSeconds=$policy.LockoutDuration.TotalSeconds; Dedicated=$true; SingleDC=$true
}
$state | ConvertTo-Json | Set-Content -LiteralPath $OutFile -Encoding UTF8
$state | Format-List
Write-LabLog "ACCOUNT_STATE account=$Account purpose=$Purpose evidence=$OutFile"
