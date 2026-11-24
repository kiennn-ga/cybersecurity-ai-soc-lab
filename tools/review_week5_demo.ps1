# Scoped public-file review and optional README offline smoke check.
# No Git, Docker, native SCH, VM, real .env, directory enumeration or config write.
[CmdletBinding()]
param([switch]$RunOfflineChecks)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$utf8=New-Object Text.UTF8Encoding($false)
$paths=@(
    'README.md','.gitignore','docker-compose.yml',
    'docs/week5-acceptance-summary.md','docs/baseline-comparison.md',
    'docs/week5-demo-guide.md','docs/limitations.md','docs/evaluation.md','docs/week4-open-items.md',
    'splunk-config/apps/soc_lab/README.md',
    'evaluation/week5_acceptance.csv','evaluation/week5_reports/week5_acceptance_public.json',
    'ai-service/tests/fixtures/payloads/README.md',
    'ai-service/tests/fixtures/payloads/ps-001-1.json',
    'ai-service/tests/fixtures/payloads/ps-001-4104.json',
    'ai-service/tests/fixtures/payloads/persist-review-4698.json',
    'ai-service/tests/fixtures/payloads/cd-001-10.json',
    'ai-service/tests/fixtures/payloads/bf-001-4625.json'
)
$report=[ordered]@{status='SCOPED_REVIEW_INCOMPLETE';files=@();findings=@();optional_env_example_present=$false;
    ignore_patterns_present=$false;offline_checks_requested=[bool]$RunOfflineChecks;offline_checks_exit=$null;
    native_execution_performed=$false;git_tracking_checked=$false;whole_repository_secret_free_claim=$false;
    config_modified=$false;sch_acceptance_changed=$false;error=$null}
function Finding([string]$Path,[int]$Line,[string]$Category,[string]$Severity){
    $report.findings+=@{path=$Path;line=$Line;category=$Category;severity=$Severity}
}
$optional=Join-Path $root '.env.example'
if(Test-Path -LiteralPath $optional -PathType Leaf){$paths+='.env.example';$report.optional_env_example_present=$true}
$output=Join-Path $root ('logs/week5-demo-review-'+[guid]::NewGuid().ToString('N')+'.json')
try{
    foreach($relative in $paths){
        $path=Join-Path $root $relative
        $item=Get-Item -LiteralPath $path -ErrorAction Stop
        if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw ('Expected regular file: '+$relative)}
        if($item.Length -gt 2MB){throw ('File exceeds scoped read limit: '+$relative)}
        $text=[IO.File]::ReadAllText($path,[Text.Encoding]::UTF8)
        $report.files+=@{path=$relative;sha256=(Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()}
        $number=0
        foreach($line in ($text -split '\r?\n')){
            $number++
            if($line -match '-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----' -or
               $line -match '\bAKIA[A-Z0-9]{16}\b' -or
               $line -match '\bgh[pousr]_[A-Za-z0-9]{30,}\b' -or
               $line -match '\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b'){
                Finding $relative $number 'KEY_OR_TOKEN_CANDIDATE' 'REVIEW_REQUIRED'
            }
            $assignment=[regex]::Match($line,'(?i)(?:^|[\s"''])\b(?:api[_-]?key|password|secret|SPLUNK_PASSWORD)\b["'']?\s*[:=]\s*["'']?([^\s"'',;]+)')
            if($assignment.Success){
                $value=$assignment.Groups[1].Value
                $placeholder=($value -match '(?i)^(?:\$|<|\{|null|none|false|true|n/a|example|placeholder|your|change.?me|replace|test|dummy|fake|redacted)')
                if($value.Length -ge 8 -and -not $placeholder){Finding $relative $number 'CREDENTIAL_ASSIGNMENT_CANDIDATE' 'REVIEW_REQUIRED'}
            }
            if($line -match '(?<!\d)(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?!\d)'){
                Finding $relative $number 'PRIVATE_IP_REVIEW' 'NOTE'
            }
            if($line -match '\bS-1-5-21-(?:\d+-){2,}\d+\b'){
                Finding $relative $number 'SID_REVIEW' 'NOTE'
            }
            if($line -match '(?i)[A-Z]:\\Users\\(?!Administrator\b|Public\b|Default\b|example\b|fixture\b)[^\\\s"'']+'){
                Finding $relative $number 'PERSONAL_PROFILE_PATH_REVIEW' 'NOTE'
            }
        }
    }
    $ignoreLines=@(Get-Content -Encoding UTF8 -LiteralPath (Join-Path $root '.gitignore'))
    foreach($pattern in @('.env','logs/','tmp/')){
        if($ignoreLines -cnotcontains $pattern){throw ('Required ignore pattern missing: '+$pattern)}
    }
    $report.ignore_patterns_present=$true
    $blocking=@($report.findings|Where-Object {$_.severity -ceq 'REVIEW_REQUIRED'})
    if($blocking.Count -gt 0){
        $report.status='SCOPED_CREDENTIAL_REVIEW_REQUIRED_NO_TEST_RUN'
        throw 'Credential candidates found; inspect listed file/line locally. Values are not printed.'
    }
    if($RunOfflineChecks){
        Get-Command python -ErrorAction Stop|Out-Null
        Push-Location $root
        try{
            & python -m unittest tests.test_webhook_echo tests.test_splunk_app
            $report.offline_checks_exit=$LASTEXITCODE
        }finally{Pop-Location}
        if($report.offline_checks_exit -ne 0){
            $report.status='OFFLINE_DEMO_CHECKS_FAILED_STOP_NO_RETRY'
            throw 'README offline checks failed; preserve raw console output. No retry.'
        }
    }
    $report.status=if($report.findings.Count -gt 0){'PASS_SCOPED_CHECKS_WITH_IDENTITY_REVIEW_NOTES'}else{'PASS_SCOPED_PUBLIC_FILE_AND_OPTIONAL_OFFLINE_CHECKS'}
}catch{
    $report.error=$_.Exception.Message
    throw
}finally{
    $bytes=$utf8.GetBytes(($report|ConvertTo-Json -Depth 12))
    $stream=[IO.File]::Open($output,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
    Write-Host ('STATUS: '+$report.status)
    Write-Host ('EVIDENCE: '+$output)
}
