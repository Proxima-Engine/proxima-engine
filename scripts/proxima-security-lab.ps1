[CmdletBinding()]
param(
    [ValidateSet('all','postgres','mysql','mariadb','cockroach','mongodb','redis','sqlserver','sqlite','oracle','dynamodb','cassandra','elasticsearch','opensearch')]
    [string]$Database = 'all',
    [string]$OutputDirectory = '',
    [switch]$NoBuild,
    [switch]$KeepResources,
    [switch]$Benchmark,
    [int]$Tenants = 50000,
    [int]$Concurrency = 25000,
    [int]$Jobs = 0,
    [int]$Duration = 60,
    [int]$RampIntervalMs = 1000,
    [int]$Port = 0
)
$ErrorActionPreference = 'Stop'
if ($Port -le 0) {
    $Port = 6432
    if ($env:PROXIMA_ENGINE_HOST_PORT) { $Port = [int]$env:PROXIMA_ENGINE_HOST_PORT }
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$cliArgs = @('--database', $Database, '--tenants', [string]$Tenants, '--concurrency', [string]$Concurrency, '--duration', [string]$Duration, '--ramp-interval-ms', [string]$RampIntervalMs, '--port', [string]$Port)
if ($Jobs -gt 0) { $cliArgs += @('--jobs', [string]$Jobs) }
if ($OutputDirectory) { $cliArgs += @('--output-dir', $OutputDirectory) }
if ($NoBuild) { $cliArgs += '--no-build' }
if ($KeepResources) { $cliArgs += '--keep-resources' }
if ($Benchmark) { $cliArgs += '--benchmark' }

# Prefer WSL so the exact same Bash/Python implementation runs on Windows 11.
$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($wsl) {
    $linuxRootRaw = & wsl.exe wslpath -a $root 2>$null
    $linuxRoot = ([string]($linuxRootRaw | Select-Object -Last 1)).Trim()
    if ($LASTEXITCODE -eq 0 -and $linuxRoot) {
        $wslArgs = @()
        for ($i = 0; $i -lt $cliArgs.Count; $i++) {
            if ($cliArgs[$i] -eq '--output-dir' -and ($i + 1) -lt $cliArgs.Count) {
                $linuxOutputRaw = & wsl.exe wslpath -a $cliArgs[$i + 1] 2>$null
                $linuxOutput = ([string]($linuxOutputRaw | Select-Object -Last 1)).Trim()
                if ($LASTEXITCODE -ne 0) { throw 'Could not translate OutputDirectory into the WSL filesystem.' }
                $wslArgs += '--output-dir'
                $wslArgs += $linuxOutput
                $i++
            } else { $wslArgs += $cliArgs[$i] }
        }
        # WSL does not automatically inherit every Windows process variable.
        # Forward provider credentials and PROXIMA_* overrides so external-provider
        # suites behave the same from PowerShell as they do from an Ubuntu shell.
        $forwardNames = @()
        $forwardNames += (Get-ChildItem Env: | Where-Object {
            $_.Name -like 'PROXIMA_*' -or
            $_.Name -in @('AWS_REGION','AWS_DEFAULT_REGION','AWS_PROFILE','AWS_ACCESS_KEY_ID',
                'AWS_SECRET_ACCESS_KEY','AWS_SESSION_TOKEN','AWS_SHARED_CREDENTIALS_FILE',
                'AWS_CONFIG_FILE','MSSQL_SA_PASSWORD','ORACLE_PASSWORD','ORACLE_USER',
                'ELASTICSEARCH_URL','ELASTICSEARCH_ADMIN_USER','ELASTICSEARCH_ADMIN_PASSWORD',
                'OPENSEARCH_URL','OPENSEARCH_ADMIN_USER','OPENSEARCH_ADMIN_PASSWORD',
                'DYNAMODB_TEST_TABLE','DYNAMODB_SORT_KEY','AWS_PROFILE_TENANT_A','AWS_PROFILE_TENANT_B')
        } | ForEach-Object { $_.Name })
        $existingWslEnv = @()
        if ($env:WSLENV) { $existingWslEnv = $env:WSLENV.Split(':') }
        $env:WSLENV = (@($existingWslEnv) + @($forwardNames) | Where-Object { $_ } | Select-Object -Unique) -join ':'

        Push-Location $root
        try {
            & wsl.exe --cd $linuxRoot bash scripts/verify-tenant-security.sh --demo @wslArgs
            exit $LASTEXITCODE
        } finally { Pop-Location }
    }
}

# Git Bash plus native Python is the fallback when WSL is not installed.
$bash = Get-Command bash -ErrorAction SilentlyContinue
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) { $python = Get-Command python3 -ErrorAction SilentlyContinue }
if (-not $bash -or -not $python) {
    throw 'Install WSL 2 (recommended) or Git Bash plus Python 3, then retry.'
}
$script = Join-Path $PSScriptRoot 'proxima-security-lab.py'
Push-Location $root
try {
    & $python.Source $script @cliArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally { Pop-Location }
