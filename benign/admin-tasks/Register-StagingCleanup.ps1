# After the monthly patch install, schedules removal of the patch staging folder at the next
# logon, as the patch runbook does: one RunOnce value that only deletes that folder.
param(
    [string]$StagingDir = (Join-Path $env:ProgramData 'PatchStaging')
)

New-Item -ItemType Directory -Force -Path $StagingDir | Out-Null
Set-Content -Path (Join-Path $StagingDir 'manifest.txt') -Value "KB-staging $(Get-Date -Format yyyy-MM)"
& reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' /v PatchStagingCleanup /t REG_SZ /d "cmd.exe /c rmdir /s /q `"$StagingDir`"" /f
