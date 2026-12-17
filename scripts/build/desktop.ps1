param(
    [ValidateSet("fast", "production", "release")]
    [string]$Mode = "fast"
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$pipeline = Join-Path $PSScriptRoot "desktop-pipeline.cmd"
if (-not (Test-Path -LiteralPath $pipeline -PathType Leaf)) {
    throw "Desktop build pipeline is missing: $pipeline"
}

$timer = [System.Diagnostics.Stopwatch]::StartNew()
Push-Location $root
try {
    & $pipeline $Mode
    $exitCode = $LASTEXITCODE
} finally {
    Pop-Location
    $timer.Stop()
}

if ($env:GITHUB_STEP_SUMMARY) {
    "- Desktop $Mode build pipeline: $([math]::Round($timer.Elapsed.TotalSeconds, 1)) seconds" |
        Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Append
}
exit $exitCode
