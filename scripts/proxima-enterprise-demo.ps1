[CmdletBinding()]
param(
  [ValidateSet('all','postgres','mysql','mariadb','cockroach','mongodb','redis','sqlserver','sqlite','oracle','dynamodb','cassandra','elasticsearch','opensearch')]
  [string]$Database = 'all',
  [string]$OutputDirectory = '',
  [switch]$NoBuild,
  [switch]$KeepResources,
  [int]$Tenants = 50000,
  [int]$Concurrency = 25000,
  [int]$RampIntervalMs = 1000,
  [int]$Port = 0
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$demoArgs = @('--database',$Database,'--tenants',[string]$Tenants,'--concurrency',[string]$Concurrency,'--ramp-interval-ms',[string]$RampIntervalMs)
if ($Port -gt 0) { $demoArgs += @('--port',[string]$Port) }
if ($OutputDirectory) { $demoArgs += @('--output-dir',$OutputDirectory) }
if ($NoBuild) { $demoArgs += '--no-build' }
if ($KeepResources) { $demoArgs += '--keep-resources' }
$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($wsl) {
  $linuxRoot = (& wsl.exe wslpath -a $root).Trim()
  if ($LASTEXITCODE -ne 0 -or -not $linuxRoot) { throw 'Unable to resolve repository path in WSL.' }
  $linuxArgs = @()
  for ($i=0; $i -lt $demoArgs.Count; $i++) {
    if ($demoArgs[$i] -eq '--output-dir' -and ($i+1) -lt $demoArgs.Count) {
      $linuxOutput = (& wsl.exe wslpath -a $demoArgs[$i+1]).Trim()
      if ($LASTEXITCODE -ne 0) { throw 'Unable to resolve output directory in WSL.' }
      $linuxArgs += '--output-dir'; $linuxArgs += $linuxOutput; $i++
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
