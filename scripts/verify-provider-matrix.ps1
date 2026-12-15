[CmdletBinding()]
param(
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path,
    [string]$OutputDirectory = (Join-Path (Join-Path $PSScriptRoot '..') 'verification-results'),
    [switch]$AllowSkips
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Test-Path (Join-Path $ProjectRoot 'Cargo.toml'))) {
    throw "Cargo.toml was not found under ProjectRoot: $ProjectRoot"
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$runId = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$results = [System.Collections.Generic.List[object]]::new()

function Add-Result([string]$Name, [string]$Status, [string]$Detail, [double]$Seconds = 0) {
    $results.Add([pscustomobject]@{
        provider = $Name
        status = $Status
        duration_seconds = [math]::Round($Seconds, 2)
        detail = $Detail
    })
}

function Invoke-CargoCheck([string]$Name, [string[]]$Arguments) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $logPath = Join-Path $OutputDirectory "$runId-$Name.log"
    $nativePreferenceAvailable = Test-Path Variable:PSNativeCommandUseErrorActionPreference
    if ($nativePreferenceAvailable) { $previousNativePreference = $PSNativeCommandUseErrorActionPreference }
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        & cargo @Arguments 2>&1 | ForEach-Object {
            $line = [string]$_
            Add-Content -LiteralPath $logPath -Value $line
            Write-Host $line
        }
        $exitCode = $LASTEXITCODE
    } finally {
        if ($nativePreferenceAvailable) { $PSNativeCommandUseErrorActionPreference = $previousNativePreference }
    }
    $timer.Stop()
    if ($exitCode -eq 0) { Add-Result $Name 'PASS' 'Command completed successfully.' $timer.Elapsed.TotalSeconds }
    else { Add-Result $Name 'FAIL' "cargo exited with code $exitCode." $timer.Elapsed.TotalSeconds }
    return ($exitCode -eq 0)
}

function Invoke-ProviderSuite($Spec) {
    if ([Environment]::GetEnvironmentVariable($Spec.Env) -ne '1') {
        Add-Result $Spec.Name 'SKIP' "Not run. Set $($Spec.Env)=1 after provisioning the real provider and its isolated test credentials."
        return
    }
    if ($Spec.CargoArgs) {
        $null = Invoke-CargoCheck $Spec.Key $Spec.CargoArgs
        return
    }
    $scriptPath = Join-Path $ProjectRoot $Spec.Script
    if (-not (Test-Path $scriptPath)) {
        Add-Result $Spec.Name 'NOT_IMPLEMENTED' "Required provider acceptance script is missing: $($Spec.Script)"
        return
    }
    $bash = Get-Command bash -ErrorAction SilentlyContinue
    if (-not $bash) {
        Add-Result $Spec.Name 'SKIP' 'bash is unavailable in this PowerShell environment; run the suite from WSL or install Git Bash.'
        return
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $logPath = Join-Path $OutputDirectory "$runId-$($Spec.Key).log"
    try {
        & $bash.Source $scriptPath 2>&1 | ForEach-Object {
            $line = [string]$_
            Add-Content -LiteralPath $logPath -Value $line
            Write-Host $line
        }
        $exitCode = $LASTEXITCODE
        if ($exitCode -eq 0) { Add-Result $Spec.Name 'PASS' 'Provider acceptance script completed successfully.' $timer.Elapsed.TotalSeconds }
        else { Add-Result $Spec.Name 'FAIL' "Provider acceptance script exited with code $exitCode." $timer.Elapsed.TotalSeconds }
    } catch {
        Add-Result $Spec.Name 'FAIL' $_.Exception.Message $timer.Elapsed.TotalSeconds
    } finally { $timer.Stop() }
}

Push-Location $ProjectRoot
try {
    # Formatting is check-only. This verifier never runs cargo fmt --all or mutates source files.
    $null = Invoke-CargoCheck 'rustfmt-check' @('fmt', '--all', '--', '--check')
    $null = Invoke-CargoCheck 'workspace-check' @('check', '--workspace', '--all-targets')
    $null = Invoke-CargoCheck 'library-unit-tests' @('test', '-p', 'proxima-engine', '--lib')
    $null = Invoke-CargoCheck 'engine-unit-tests' @('test', '-p', 'proxima-engine', '--bin', 'proxima-engine')

    $providerSpecs = @(
        @{ Name='PostgreSQL'; Key='postgresql'; Env='PROXIMA_RUN_POSTGRESQL_ACCEPTANCE'; CargoArgs=@('test','-p','proxima-engine','--test','postgres_integration','--','--ignored') },
        @{ Name='MySQL 8'; Key='mysql'; Env='PROXIMA_RUN_MYSQL_ACCEPTANCE'; Script='scripts/test-mysql-gateways-ci.sh' },
        @{ Name='MariaDB'; Key='mariadb'; Env='PROXIMA_RUN_MARIADB_ACCEPTANCE'; CargoArgs=@('test','-p','proxima-engine','--test','mariadb_gateway_integration','--','--ignored') },
        @{ Name='CockroachDB'; Key='cockroachdb'; Env='PROXIMA_RUN_COCKROACHDB_ACCEPTANCE'; Script='scripts/test-cockroachdb-tenant-isolation-ci.sh' },
        @{ Name='MongoDB'; Key='mongodb'; Env='PROXIMA_RUN_MONGODB_ACCEPTANCE'; Script='scripts/test-mongodb-tenant-isolation-ci.sh' },
        @{ Name='Redis'; Key='redis'; Env='PROXIMA_RUN_REDIS_ACCEPTANCE'; Script='scripts/test-redis-tenant-gateway-ci.sh' },
        @{ Name='Microsoft SQL Server'; Key='sqlserver'; Env='PROXIMA_RUN_SQLSERVER_ACCEPTANCE'; Script='scripts/test-sqlserver-tenant-isolation-ci.sh' },
        @{ Name='SQLite'; Key='sqlite'; Env='PROXIMA_RUN_SQLITE_ACCEPTANCE'; CargoArgs=@('test','-p','proxima-engine','sqlite_tenant') },
        @{ Name='Oracle Database'; Key='oracle'; Env='PROXIMA_RUN_ORACLE_ACCEPTANCE'; Script='scripts/test-oracle-tenant-isolation-ci.sh' },
        @{ Name='Amazon DynamoDB'; Key='dynamodb'; Env='PROXIMA_RUN_DYNAMODB_ACCEPTANCE'; Script='scripts/test-dynamodb-leading-keys-aws.sh' },
        @{ Name='Apache Cassandra'; Key='cassandra'; Env='PROXIMA_RUN_CASSANDRA_ACCEPTANCE'; Script='scripts/test-cassandra-tenant-isolation-ci.sh' },
        @{ Name='Elasticsearch'; Key='elasticsearch'; Env='PROXIMA_RUN_ELASTICSEARCH_ACCEPTANCE'; Script='scripts/test-elasticsearch-tenant-isolation.sh' },
        @{ Name='OpenSearch'; Key='opensearch'; Env='PROXIMA_RUN_OPENSEARCH_ACCEPTANCE'; Script='scripts/test-opensearch-tenant-isolation.sh' }
    )
    foreach ($spec in $providerSpecs) { Invoke-ProviderSuite $spec }

    if ([Environment]::GetEnvironmentVariable('PROXIMA_RUN_SQLSERVER_TDS_ACCEPTANCE') -eq '1') {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $tdsScript = Join-Path $ProjectRoot 'scripts/test-sqlserver-tds-gateway.ps1'
        if (-not (Test-Path $tdsScript)) {
            Add-Result 'SQL Server TDS protocol acceptance' 'NOT_IMPLEMENTED' 'TDS acceptance script is missing.'
        } else {
            try {
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tdsScript
                $tdsExit = $LASTEXITCODE
                if ($tdsExit -eq 0) { Add-Result 'SQL Server TDS protocol acceptance' 'PASS' 'TDS login routing and cross-tenant denial passed.' $timer.Elapsed.TotalSeconds }
                else { Add-Result 'SQL Server TDS protocol acceptance' 'FAIL' "TDS acceptance exited with code $tdsExit." $timer.Elapsed.TotalSeconds }
            } catch { Add-Result 'SQL Server TDS protocol acceptance' 'FAIL' $_.Exception.Message $timer.Elapsed.TotalSeconds }
        }
        $timer.Stop()
    } else {
        Add-Result 'SQL Server TDS protocol acceptance' 'SKIP' 'Not run. Set PROXIMA_RUN_SQLSERVER_TDS_ACCEPTANCE=1 after provisioning SQL Server.'
    }

    $failed = @($results | Where-Object { $_.status -eq 'FAIL' }).Count
    $skipped = @($results | Where-Object { $_.status -eq 'SKIP' }).Count
    $notImplemented = @($results | Where-Object { $_.status -eq 'NOT_IMPLEMENTED' }).Count
    $providerRows = @($results | Where-Object { $_.provider -notin @('rustfmt-check','workspace-check','library-unit-tests','engine-unit-tests','SQL Server TDS protocol acceptance') })
    $providerPassed = @($providerRows | Where-Object { $_.status -eq 'PASS' }).Count
    $providerTotal = 13
    if ($failed -gt 0) { $gate = 'FAILED' }
    elseif (($skipped + $notImplemented) -gt 0 -and -not $AllowSkips) { $gate = 'BLOCKED_BY_SKIPS_OR_NOT_IMPLEMENTED' }
    elseif (($skipped + $notImplemented) -gt 0) { $gate = 'DIAGNOSTIC_WITH_SKIPS' }
    elseif ($providerPassed -lt $providerTotal) { $gate = 'INCOMPLETE_PROVIDER_COVERAGE' }
    else { $gate = 'PASS' }

    $report = [pscustomobject]@{
        schema_version = 2
        run_id = $runId
        generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        project_root = $ProjectRoot
        rustc = (& rustc --version 2>&1 | Out-String).Trim()
        cargo = (& cargo --version 2>&1 | Out-String).Trim()
        acceptance_gate = $gate
        provider_coverage = [pscustomobject]@{ passed = $providerPassed; required = $providerTotal }
        summary = [pscustomobject]@{ pass = @($results | Where-Object status -eq 'PASS').Count; fail = $failed; skip = $skipped; not_implemented = $notImplemented }
        results = $results
    }
    $jsonPath = Join-Path $OutputDirectory "$runId-provider-matrix.json"
    $mdPath = Join-Path $OutputDirectory "$runId-provider-matrix.md"
    $report | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 $jsonPath
    $lines = @('# Proxima provider verification', '', "Run: $runId", '', "Acceptance gate: **$gate**", '', "Provider coverage: **$providerPassed / $providerTotal PASS**", '', '| Provider/check | Status | Detail |', '|---|---|---|')
    foreach ($item in $results) {
        $detail = ($item.detail -replace '\|','\\|')
        $lines += "| $($item.provider) | $($item.status) | $detail |"
    }
    $lines | Set-Content -Encoding UTF8 $mdPath
    Write-Host "Acceptance gate: $gate"
    Write-Host "JSON report: $jsonPath"
    Write-Host "Markdown report: $mdPath"
    if ($failed -gt 0) { exit 1 }
    if (($skipped + $notImplemented) -gt 0 -and -not $AllowSkips) { exit 2 }
} finally {
    Pop-Location
}
