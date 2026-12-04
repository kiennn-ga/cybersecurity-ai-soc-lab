# Confirms that an internal web portal answers after patching, as in the monitoring runbook.
# Runs in a clean child shell so the operator's profile and proxy settings do not interfere.
param(
    [Parameter(Mandatory)][string]$Uri
)

$check = "try { (Invoke-WebRequest -Uri '$Uri' -UseBasicParsing -TimeoutSec 10).StatusCode } " +
         "catch { 'no answer: ' + `$_.Exception.Message }"
& powershell.exe -NoProfile -NonInteractive -Command $check
