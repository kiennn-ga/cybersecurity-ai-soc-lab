# Monitoring reported steady memory growth of the LSA process on this domain controller.
# Collects its memory counters and file version for the vendor support case.
$lsass = Get-Process -Name lsass
$lsass | Select-Object Id, HandleCount, @{ n = 'WorkingSetMB'; e = { [math]::Round($_.WorkingSet64 / 1MB, 1) } },
    @{ n = 'PrivateMB'; e = { [math]::Round($_.PrivateMemorySize64 / 1MB, 1) } } | Format-Table -AutoSize
Get-Process -Name lsass -FileVersionInfo | Select-Object FileName, FileVersion | Format-List
