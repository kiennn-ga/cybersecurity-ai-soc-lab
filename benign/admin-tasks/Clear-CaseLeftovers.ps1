# Removes what the week 10 admin-task cases and the S1/S2 persistence variants leave behind
# (README.md, week 10 table). Uses PowerShell cmdlets only, so cleanup starts no schtasks.exe
# or reg.exe process. Safe to run again: missing items are skipped.
#
#   .\Clear-CaseLeftovers.ps1 -Case pr-ime-run-repair     # one case, after its run
#   .\Clear-CaseLeftovers.ps1 -Case s1                    # S1: HKCU Run OneDriveSync
#   .\Clear-CaseLeftovers.ps1 -Case s2                    # S2: task TimeFix\HourlyResync
#   .\Clear-CaseLeftovers.ps1                             # everything, then the check
param(
    [ValidateSet('all', 'ps-agent-version-check', 'ps-disk-report-logo', 'ps-proxy-pac-refresh',
                 'pr-time-resync-task', 'pr-ime-run-repair', 'pr-driverpack-runonce', 'pr-wer-cleanup-task',
                 's1', 's2')]
    [string]$Case = 'all'
)

$hklmRun = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$hklmRunOnce = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
$hkcuRun = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

$items = @{
    'ps-agent-version-check' = @{ Paths = @("$env:ProgramData\AgentUpdate") }
    'ps-disk-report-logo'    = @{ Paths = @("$env:ProgramData\OpsReports\disk") }
    'ps-proxy-pac-refresh'   = @{ Paths = @("$env:ProgramFiles\NetTools", "$env:ProgramData\NetTools") }
    'pr-time-resync-task'    = @{ Task = @('\TimeFix\', 'HourlyResync'); Paths = @("$env:ProgramFiles\TimeFix") }
    'pr-ime-run-repair'      = @{ Value = @($hklmRun, 'ctfmon'); Paths = @("$env:ProgramFiles\InputFix") }
    'pr-driverpack-runonce'  = @{ Value = @($hklmRunOnce, 'DriverPackFinish'); Paths = @("$env:ProgramFiles\DriverPack") }
    'pr-wer-cleanup-task'    = @{ Task = @('\WerCleanup\', 'Weekly'); Paths = @("$env:ProgramFiles\WerCleanup") }
    's1'                     = @{ Value = @($hkcuRun, 'OneDriveSync') }
    's2'                     = @{ Task = @('\TimeFix\', 'HourlyResync') }
}

$cases = if ($Case -eq 'all') { $items.Keys | Sort-Object } else { @($Case) }
foreach ($name in $cases) {
    $item = $items[$name]
    if ($item.Task) {
        $task = Get-ScheduledTask -TaskPath $item.Task[0] -TaskName $item.Task[1] -ErrorAction SilentlyContinue
        if ($task) { $task | Unregister-ScheduledTask -Confirm:$false; Write-Output "[$name] task $($item.Task[0])$($item.Task[1]) removed" }
    }
    if ($item.Value) {
        if (Get-ItemProperty -Path $item.Value[0] -Name $item.Value[1] -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -Path $item.Value[0] -Name $item.Value[1]
            Write-Output "[$name] value $($item.Value[1]) removed from $($item.Value[0])"
        }
    }
    foreach ($path in @($item.Paths)) {
        if ($path -and (Test-Path $path)) { Remove-Item $path -Recurse -Force; Write-Output "[$name] $path removed" }
    }
}

# Check: nothing of the cases may remain.
$left = @()
foreach ($t in @(@('\TimeFix\', 'HourlyResync'), @('\WerCleanup\', 'Weekly'))) {
    if (Get-ScheduledTask -TaskPath $t[0] -TaskName $t[1] -ErrorAction SilentlyContinue) { $left += "task $($t[0])$($t[1])" }
}
foreach ($v in @(@($hklmRun, 'ctfmon'), @($hklmRunOnce, 'DriverPackFinish'), @($hkcuRun, 'OneDriveSync'))) {
    if (Get-ItemProperty -Path $v[0] -Name $v[1] -ErrorAction SilentlyContinue) { $left += "value $($v[1])" }
}
if ($Case -eq 'all') {
    foreach ($item in $items.Values) { foreach ($path in @($item.Paths)) { if ($path -and (Test-Path $path)) { $left += $path } } }
}
if ($left) { Write-Output "LEFT: $($left -join '; ')" } else { Write-Output "CLEAN" }
