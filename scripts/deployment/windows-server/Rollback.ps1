<#
.SYNOPSIS
    Restores the previous Firewall Migration Tool Static Web Edition release on IIS.
#>
[CmdletBinding()]
param(
    [string]$SiteName = "FirewallMigrationTool",
    [string]$DeployRoot = "C:\inetpub\fwmigrate",
    [string]$TargetRelease = "",
    [string]$HealthCheckUrl = ""
)

$ErrorActionPreference = "Stop"
Import-Module WebAdministration

if (-not $TargetRelease) {
    $marker = Join-Path $DeployRoot "previous-release.txt"
    if (-not (Test-Path $marker)) {
        throw "No previous-release.txt found under $DeployRoot. Specify -TargetRelease explicitly."
    }
    $TargetRelease = (Get-Content $marker -TotalCount 1).Trim()
}

if (-not (Test-Path $TargetRelease)) {
    throw "Rollback target directory does not exist: $TargetRelease"
}

foreach ($required in @("index.html", "version.json")) {
    if (-not (Test-Path (Join-Path $TargetRelease $required))) {
        throw "Rollback target is missing required file: $required"
    }
}

$active = (Get-ItemProperty "IIS:\Sites\$SiteName" -Name "physicalPath").Value
Set-ItemProperty "IIS:\Sites\$SiteName" -Name "physicalPath" -Value $TargetRelease
Set-Content -Path (Join-Path $DeployRoot "previous-release.txt") -Value $active
Write-Host "Rolled back '$SiteName' from '$active' to '$TargetRelease'."

if ($HealthCheckUrl) {
    $base = $HealthCheckUrl.TrimEnd("/")
    $verResp = Invoke-WebRequest -Uri "$base/version.json" -UseBasicParsing -TimeoutSec 15
    if ($verResp.StatusCode -ne 200) {
        throw "Rollback health check failed: HTTP $($verResp.StatusCode)"
    }
    $ver = $verResp.Content | ConvertFrom-Json
    Write-Host "Health check passed after rollback: buildId=$($ver.buildId)"
}
