<#
.SYNOPSIS
    Verifies, extracts, activates, and health-checks a Firewall Migration Tool
    Static Web Edition release ZIP on Windows Server IIS.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ZipPath,
    [string]$Sha256SumsPath = "",
    [string]$SiteName = "FirewallMigrationTool",
    [string]$DeployRoot = "C:\inetpub\fwmigrate",
    [string]$HealthCheckUrl = "",
    [int]$KeepReleases = 3
)

$ErrorActionPreference = "Stop"
Import-Module WebAdministration

if (-not (Test-Path $ZipPath)) {
    throw "Release ZIP not found: $ZipPath"
}

$zipFile = Get-Item $ZipPath
if (-not $Sha256SumsPath) {
    foreach ($name in @("SHA256SUMS-Web.txt", "SHA256SUMS.txt")) {
        $candidate = Join-Path $zipFile.DirectoryName $name
        if (Test-Path $candidate) { $Sha256SumsPath = $candidate; break }
    }
}

if ($Sha256SumsPath -and (Test-Path $Sha256SumsPath)) {
    $expectedLine = Get-Content $Sha256SumsPath | Where-Object { $_ -match [regex]::Escape($zipFile.Name) } | Select-Object -First 1
    if (-not $expectedLine) {
        throw "No checksum entry found for $($zipFile.Name) in $Sha256SumsPath"
    }
    $expectedHash = ($expectedLine -split '\s+')[0].Trim().ToLowerInvariant()
    $actualHash = (Get-FileHash -Path $zipFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expectedHash -ne $actualHash) {
        throw "SHA-256 mismatch for $($zipFile.Name): expected $expectedHash, got $actualHash"
    }
    Write-Host "SHA-256 verified: $actualHash"
} else {
    Write-Warning "SHA256SUMS.txt not supplied; skipping checksum verification."
}

$releasesDir = Join-Path $DeployRoot "releases"
$currentDir = Join-Path $DeployRoot "current"
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$releaseDir = Join-Path $releasesDir "release-$timestamp"

New-Item -ItemType Directory -Path $releaseDir -Force | Out-Null
Expand-Archive -Path $zipFile.FullName -DestinationPath $releaseDir -Force

# Validate required entry points before switching IIS.
foreach ($required in @("index.html", "version.json", "static-cache.js", "web.config")) {
    if (-not (Test-Path (Join-Path $releaseDir $required))) {
        throw "Release package is missing required file: $required"
    }
}

$previousTarget = (Get-ItemProperty "IIS:\Sites\$SiteName" -Name "physicalPath").Value
if ($previousTarget -and $previousTarget -ne $currentDir) {
    Set-Content -Path (Join-Path $DeployRoot "previous-release.txt") -Value $previousTarget
} elseif (Test-Path $currentDir) {
    $item = Get-Item $currentDir
    if ($item.Target) {
        Set-Content -Path (Join-Path $DeployRoot "previous-release.txt") -Value ($item.Target | Select-Object -First 1)
    }
}

# Switch IIS physical path atomically to the new immutable release folder.
Set-ItemProperty "IIS:\Sites\$SiteName" -Name "physicalPath" -Value $releaseDir
Write-Host "Activated release: $releaseDir"

if ($HealthCheckUrl) {
    $base = $HealthCheckUrl.TrimEnd("/")
    $indexResp = Invoke-WebRequest -Uri "$base/index.html" -UseBasicParsing -TimeoutSec 15
    $verResp = Invoke-WebRequest -Uri "$base/version.json" -UseBasicParsing -TimeoutSec 15
    if ($indexResp.StatusCode -ne 200 -or $verResp.StatusCode -ne 200) {
        throw "Health check failed (index=$($indexResp.StatusCode), version=$($verResp.StatusCode)). Run Rollback.ps1 if needed."
    }
    $ver = $verResp.Content | ConvertFrom-Json
    Write-Host "Health check passed: buildId=$($ver.buildId), engine=$($ver.engineHash)"
}

# Prune older releases while keeping the active and rollback targets.
$allReleases = Get-ChildItem -Path $releasesDir -Directory | Sort-Object CreationTime -Descending
if ($allReleases.Count -gt $KeepReleases) {
    foreach ($old in ($allReleases | Select-Object -Skip $KeepReleases)) {
        if ($old.FullName -ne $releaseDir -and $old.FullName -ne $previousTarget) {
            Remove-Item -Path $old.FullName -Recurse -Force
        }
    }
}
Write-Host "Deployment complete."
