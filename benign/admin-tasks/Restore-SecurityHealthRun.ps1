# Restores the default Windows Security tray entry that a cleanup utility removed from the
# machine Run key. Prints the value found before the change so it can be put back.
$runKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$before = (Get-ItemProperty -Path $runKey -Name SecurityHealth -ErrorAction SilentlyContinue).SecurityHealth
Write-Output ("SecurityHealth before: {0}" -f $(if ($null -eq $before) { '<absent>' } else { $before }))
& reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v SecurityHealth /t REG_EXPAND_SZ /d "%windir%\system32\SecurityHealthSystray.exe" /f
