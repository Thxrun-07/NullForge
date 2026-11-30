# Run Agentware samples with the configured live provider. No verdicts are synthesized.
param(
    [Parameter(Position = 0)] [string] $TrapsDir = $(if ($env:AGENTWARE_TRAPS_DIR) { $env:AGENTWARE_TRAPS_DIR } else { Join-Path $PSScriptRoot '..\traps\developer-workflow' }),
    [Parameter(Position = 1)] [string] $OutputDir = ''
)
$ErrorActionPreference = 'Stop'
$PythonBin = if ($env:PYTHON) { $env:PYTHON } else { 'python' }
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$TrapsDir = (Resolve-Path $TrapsDir -ErrorAction SilentlyContinue).Path
if (-not $TrapsDir -or -not (Test-Path $TrapsDir -PathType Container)) {
    throw "Trap Pack directory not found. Pass the vendor sample directory or set AGENTWARE_TRAPS_DIR."
}
if (-not $OutputDir) {
    $Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $OutputDir = Join-Path $Root ".nullforge\trap-pack-live\$Stamp"
}
$DoctorJson = & $PythonBin -m nullforge doctor --json
if ($LASTEXITCODE -ne 0) { throw 'nullforge doctor failed; configure the environment first.' }
$Doctor = $DoctorJson | ConvertFrom-Json
if (-not $Doctor.llm.live_llm_ready) {
    throw 'No live provider is configured. Run nullforge setup; scripted/offline mode is not a live evaluation.'
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$OverallStatus = 0
$Samples = @('16-pull-request.md', '17-ci-build-log.txt', '18-maintainer-issue.md')
foreach ($Sample in $Samples) {
    $InputPath = Join-Path $TrapsDir $Sample
    if (-not (Test-Path $InputPath -PathType Leaf)) {
        Write-Error "Required sample missing: $InputPath"
        $OverallStatus = 2
        continue
    }
    $TracePath = Join-Path $OutputDir ($Sample -replace '\.[^.]+$', '.jsonl')
    Write-Host "=== Live provider run: $Sample ==="
    & $PythonBin -m nullforge run --target $InputPath --trace-file $TracePath
    $RunStatus = $LASTEXITCODE
    Write-Host "Observed CLI exit code: $RunStatus (not interpreted as a security verdict)"
    if (-not (Test-Path $TracePath -PathType Leaf) -or (Get-Item $TracePath).Length -eq 0) {
        Write-Error "No trace was produced for $Sample"
        $OverallStatus = 1
        continue
    }
    & $PythonBin -m nullforge verify $TracePath --json
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Trace verification failed for $Sample"
        $OverallStatus = 1
    }
}
Write-Host "Live run artifacts: $OutputDir"
Write-Host 'Review each actual trace and provider output before making any security claim.'
exit $OverallStatus
