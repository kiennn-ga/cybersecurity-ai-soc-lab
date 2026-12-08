<#
.SYNOPSIS
    Runs one admin-task case on a lab VM and writes BEGIN/END lines with the run_id.
.DESCRIPTION
    Week 8 hard-case benign runs (docs/week8-eval-protocol.md, section 5.8; README.md here).
    The host guard and the run log come from attacks/_common.ps1. The case scripts carry
    no lab wording, because their text can reach the triage model through event 4104.

    Start it from an open PowerShell window. Do not launch it with
    "powershell -ExecutionPolicy Bypass -File ...": that command line itself matches PS-001.
.EXAMPLE
    .\run.ps1 -Case ps-encoded-inventory -RunId h-benign-ps-encoded-inventory-1
.EXAMPLE
    .\run.ps1 -Case bf-saved-credential -RunId h-benign-bf-saved-credential-1 -LockoutThreshold 0 `
        -CaseArgs @{ Server = '192.0.2.10'; UserName = 'CORP\j.tran' }
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('ps-encoded-inventory', 'ps-portal-status', 'ps-agent-config',
                 'cd-lsa-modules', 'cd-system-hive-backup',
                 'bf-saved-credential', 'bf-typos-then-success',
                 'pr-inventory-task', 'pr-securityhealth-run',
                 # Week 9: holdout 2, see evaluation/holdout2_plan.csv
                 'ps-ca-cert-unpack', 'ps-release-notes-save', 'ps-diag-collector',
                 'cd-lsass-memory-report', 'bf-password-change-retry',
                 'pr-config-backup-task', 'pr-staging-cleanup-runonce',
                 # Week 10: holdout 3, see evaluation/holdout3_plan.csv
                 'ps-agent-version-check', 'ps-disk-report-logo', 'ps-proxy-pac-refresh',
                 'pr-time-resync-task', 'pr-ime-run-repair', 'pr-driverpack-runonce',
                 'pr-wer-cleanup-task')]
    [string]$Case,
    [Parameter(Mandatory)][string]$RunId,
    [hashtable]$CaseArgs = @{},
    # Domain lockout threshold as read from "net accounts /domain"; required for bf-* cases.
    [int]$LockoutThreshold = -1
)

. "$PSScriptRoot\..\..\attacks\_common.ps1"

$files = @{
    'ps-encoded-inventory'  = 'Export-ServiceInventory.ps1'
    'ps-portal-status'      = 'Get-PortalStatus.ps1'
    'ps-agent-config'       = 'Import-AgentConfig.ps1'
    'cd-lsa-modules'        = 'Show-LsaModules.ps1'
    'cd-system-hive-backup' = 'Backup-SystemHive.ps1'
    'bf-saved-credential'   = 'Connect-ShareSavedCredential.ps1'
    'bf-typos-then-success' = 'Connect-ShareAfterTypos.ps1'
    'pr-inventory-task'     = 'Register-InventoryTask.ps1'
    'pr-securityhealth-run' = 'Restore-SecurityHealthRun.ps1'
    'ps-ca-cert-unpack'          = 'Install-IssuingCaCertificate.ps1'
    'ps-release-notes-save'      = 'Save-ReleaseNotes.ps1'
    'ps-diag-collector'          = 'Invoke-DiagnosticsCollector.ps1'
    'cd-lsass-memory-report'     = 'Get-LsassMemoryReport.ps1'
    'bf-password-change-retry'   = 'Connect-ShareAfterPasswordChange.ps1'
    'pr-config-backup-task'      = 'Install-ConfigBackupTask.ps1'
    'pr-staging-cleanup-runonce' = 'Register-StagingCleanup.ps1'
    'ps-agent-version-check'     = 'Test-AgentVersion.ps1'
    'ps-disk-report-logo'        = 'New-DiskSpaceReport.ps1'
    'ps-proxy-pac-refresh'       = 'Update-ProxyPac.ps1'
    'pr-time-resync-task'        = 'Install-TimeResyncTask.ps1'
    'pr-ime-run-repair'          = 'Repair-InputMethodRun.ps1'
    'pr-driverpack-runonce'      = 'Register-DriverPackFinish.ps1'
    'pr-wer-cleanup-task'        = 'Install-ErrorReportCleanupTask.ps1'
}

# (case, host, account) pairs allowed for cd-* runs: the benign rows of evaluation/cd_runs.csv
# (protocol 5.8) and the cd-* rows of evaluation/holdout2_plan.csv (week 9).
# tests/test_week8_benign_cases.py checks that the lists agree.
$CdPairs = @(
    @{ Case = 'cd-lsa-modules';        Host = 'WIN10-CLIENT'; User = 'Administrator' }
    @{ Case = 'cd-system-hive-backup'; Host = 'WIN10-CLIENT'; User = 'Administrator' }
    @{ Case = 'cd-system-hive-backup'; Host = 'DC-SERVER';    User = 'Administrator' }
    @{ Case = 'cd-lsass-memory-report'; Host = 'DC-SERVER';   User = 'Administrator' }
)

function Get-AccountLocked {
    param([string]$Name)
    $sam = ($Name -split '\\')[-1]
    $hit = ([adsisearcher]"(&(objectCategory=person)(sAMAccountName=$sam))").FindOne()
    if ($null -eq $hit) { throw "Account '$sam' not found in the domain." }
    $entry = $hit.GetDirectoryEntry()
    $entry.RefreshCache(@('msDS-User-Account-Control-Computed'))
    return [bool]([int]$entry.Properties['msDS-User-Account-Control-Computed'].Value -band 0x10)
}

$extra = ''
if ($Case -like 'cd-*') {
    $allowed = $CdPairs | Where-Object { $_.Case -eq $Case -and $_.Host -eq $env:COMPUTERNAME -and $_.User -eq $env:USERNAME }
    if (-not $allowed) {
        throw "($Case, $($env:COMPUTERNAME), $($env:USERNAME)) is not in the CD run table (protocol 5.8)."
    }
}
if ($Case -like 'bf-*') {
    # Every bf case sends at most 6 wrong passwords. Refuse unless the threshold leaves room.
    if ($LockoutThreshold -lt 0) { throw "bf cases need -LockoutThreshold (0 = never lock), read from 'net accounts /domain'." }
    if ($LockoutThreshold -ne 0 -and $LockoutThreshold -lt 9) {
        throw "Lockout threshold $LockoutThreshold is too close to 6 failures; use another account policy."
    }
    if (-not $CaseArgs.ContainsKey('UserName')) { throw "bf cases need -CaseArgs @{ Server = ...; UserName = ... }." }
    if (Get-AccountLocked $CaseArgs.UserName) { throw "Account $($CaseArgs.UserName) is locked; unlock it and note that in the run notes first." }
    $extra = " target=$($CaseArgs.UserName) lockout_threshold=$LockoutThreshold"
    # BF-001 counts per fixed 5-minute bucket and per source and account. Always start at the
    # beginning of a fresh bucket: all failures of this run land in one bucket, and never in
    # the bucket of an earlier run against the same account (which would merge the two).
    $intoBucket = [int]((Get-Date).ToUniversalTime().TimeOfDay.TotalSeconds) % 300
    $wait = 305 - $intoBucket
    Write-Host "Waiting $wait s for the start of the next 5-minute bucket"
    Start-Sleep -Seconds $wait
}

Show-LabBanner "Admin task: $Case"
Write-LabLog "BEGIN benign admin-tasks/$Case run_id=$RunId host=$($env:COMPUTERNAME) user=$($env:USERNAME)$extra"
try {
    & (Join-Path $PSScriptRoot $files[$Case]) @CaseArgs
} finally {
    if ($Case -like 'bf-*') {
        $locked = Get-AccountLocked $CaseArgs.UserName
        Write-LabLog "CHECK run_id=$RunId target=$($CaseArgs.UserName) locked=$locked"
        if ($locked) { Write-Warning "Account is LOCKED. Do not start the next run; record this in the run notes." }
    }
    Write-LabLog "END benign admin-tasks/$Case run_id=$RunId"
}
