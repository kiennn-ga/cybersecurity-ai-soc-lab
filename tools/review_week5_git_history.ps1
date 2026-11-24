# User-run, local read-only Git history review. No fetch/push/history rewrite.
# Writes reports only under ignored logs/. Never prints file contents or patches.
[CmdletBinding()]
param([ValidateSet('EnvHistory','Secrets')][string]$Mode='EnvHistory')
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Get-Command git -ErrorAction Stop|Out-Null
if($Mode -ceq 'Secrets'){Get-Command gitleaks -ErrorAction Stop|Out-Null}
$output=Join-Path $root ('logs/week5-git-history-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output -ErrorAction Stop|Out-Null
$summary=[ordered]@{status='HISTORY_REVIEW_INCOMPLETE';mode=$Mode;exit_code=$null;
    history_scope='Local refs reachable with --all; no fetch, remote completeness, reflog or unreachable-object claim';
    history_modified=$false;whole_repository_secret_free_claim=$false;report_path=$null;error=$null}
$utf8=New-Object Text.UTF8Encoding($false)
Push-Location $root
try{
    if($Mode -ceq 'EnvHistory'){
        $lines=@(& git --no-pager log --all '--format=%H%x09%aI' -- .env)
        $summary.exit_code=$LASTEXITCODE
        if($summary.exit_code -ne 0){throw 'Git history command failed; stop, no retry.'}
        $commits=@()
        foreach($line in $lines){
            if([string]::IsNullOrWhiteSpace([string]$line)){continue}
            $parts=([string]$line) -split "`t",2
            if($parts.Count -ne 2 -or $parts[0] -notmatch '^[0-9a-f]{40,64}$'){throw 'Unexpected Git metadata format; stop.'}
            $commits+=@{commit=$parts[0];author_date=$parts[1]}
        }
        $report=Join-Path $output 'env-history.json'
        [IO.File]::WriteAllText($report,(@{path='.env';commits=$commits;patches_read=$false}|ConvertTo-Json -Depth 6),$utf8)
        $summary.report_path=$report
        $summary['matching_commits']=$commits.Count
        $summary.status=if($commits.Count -gt 0){'ENV_HISTORY_FOUND_REVIEW_REQUIRED'}else{'NO_ENV_PATH_HISTORY_FOUND_LIMITED_CHECK_ONLY'}
    }else{
        $report=Join-Path $output 'gitleaks-history.json'
        $summary.report_path=$report
        & gitleaks git '--log-opts=--all' '--redact=100' --no-banner --no-color --report-format=json --report-path $report .
        $summary.exit_code=$LASTEXITCODE
        if($summary.exit_code -ne 0){
            $summary.status='GITLEAKS_NONZERO_REVIEW_OR_ERROR_STOP'
            throw 'Gitleaks returned nonzero; inspect redacted output/private report locally. No retry or fallback.'
        }
        $summary.status='GITLEAKS_SCAN_COMPLETED_NO_FINDINGS_UNDER_ACTIVE_CONFIGURATION'
    }
}catch{
    $summary.error=$_.Exception.Message
    throw
}finally{
    Pop-Location
    $path=Join-Path $output 'summary.json'
    [IO.File]::WriteAllText($path,($summary|ConvertTo-Json -Depth 6),$utf8)
    Write-Host ('STATUS: '+$summary.status)
    Write-Host ('EVIDENCE: '+$path)
}
