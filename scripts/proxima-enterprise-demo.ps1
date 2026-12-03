[CmdletBinding()]
param(
  [ValidateSet('all','postgres','mysql','mariadb','cockroach','mongodb','redis','sqlserver','sqlite','oracle','dynamodb','cassandra','elasticsearch','opensearch')]
  [string]$Database = 'all',
  [string]$OutputDirectory = '',
  [string]$ConfigFile = '',
  [switch]$NoBuild,
  [int]$Tenants = 2,
  [int]$Concurrency = 64,
  [int]$MaxWorkers = 512,
  [int]$DurationSeconds = 30,
  [int]$WarmupSeconds = 5,
  [int]$RampIntervalMs = 1000
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$demoArgs = @('--database',$Database,'--tenants',[string]$Tenants,'--concurrency',[string]$Concurrency,'--max-workers',[string]$MaxWorkers,'--duration-seconds',[string]$DurationSeconds,'--warmup-seconds',[string]$WarmupSeconds,'--ramp-interval-ms',[string]$RampIntervalMs)
if ($OutputDirectory) { $demoArgs += @('--output-dir',$OutputDirectory) }
if ($ConfigFile) { $demoArgs += @('--config',$ConfigFile) }
if ($NoBuild) { $demoArgs += '--no-build' }
$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($wsl) {
  $linuxRoot = (& wsl.exe wslpath -a $root).Trim()
  if ($LASTEXITCODE -ne 0 -or -not $linuxRoot) { throw 'Unable to resolve repository path in WSL.' }
  $linuxArgs = @()
  for ($i=0; $i -lt $demoArgs.Count; $i++) {
    if (($demoArgs[$i] -eq '--output-dir' -or $demoArgs[$i] -eq '--config') -and ($i+1) -lt $demoArgs.Count) {
      $linuxPath = (& wsl.exe wslpath -a $demoArgs[$i+1]).Trim()
      if ($LASTEXITCODE -ne 0) { throw "Unable to resolve path in WSL: $($demoArgs[$i+1])" }
      $linuxArgs += $demoArgs[$i]; $linuxArgs += $linuxPath; $i++
    } else { $linuxArgs += $demoArgs[$i] }
  }
  $quotedArgs = @($linuxArgs | ForEach-Object { "'" + $_.Replace("'","'\''") + "'" })
  $quotedRoot = "'" + $linuxRoot.Replace("'","'\''") + "'"
  & wsl.exe bash -lc ("cd " + $quotedRoot + " && bash scripts/proxima-enterprise-demo.sh " + ($quotedArgs -join ' '))
  exit $LASTEXITCODE
}
$bash = Get-Command bash.exe -ErrorAction SilentlyContinue
if (-not $bash) { throw 'Install WSL 2 with Ubuntu or Git Bash to run the enterprise demo.' }
Push-Location $root
try { & bash.exe scripts/proxima-enterprise-demo.sh @demoArgs; exit $LASTEXITCODE }
finally { Pop-Location }
