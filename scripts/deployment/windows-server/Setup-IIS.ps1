<#
.SYNOPSIS
    Configures an IIS static site and no-managed-code application pool for
    Firewall Migration Tool (Static Web Edition).
#>
[CmdletBinding()]
param(
    [string]$SiteName = "FirewallMigrationTool",
    [string]$AppPoolName = "FirewallMigrationToolPool",
    [string]$DeployRoot = "C:\inetpub\fwmigrate",
    [int]$HttpsPort = 443,
    [string]$HostName = "",
    [switch]$EnableWindowsAuth
)

$ErrorActionPreference = "Stop"
Import-Module WebAdministration

$currentPath = Join-Path $DeployRoot "current"
$releasesPath = Join-Path $DeployRoot "releases"

foreach ($dir in @($DeployRoot, $releasesPath, $currentPath)) {
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}

if (-not (Test-Path "IIS:\AppPools\$AppPoolName")) {
    New-WebAppPool -Name $AppPoolName | Out-Null
}
# Static content only: no .NET CLR or server-side Python runtime required.
Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name "managedRuntimeVersion" -Value ""
Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name "autoStart" -Value $true

if (-not (Test-Path "IIS:\Sites\$SiteName")) {
    $bindingParams = @{
        Name            = $SiteName
        PhysicalPath    = $currentPath
        ApplicationPool = $AppPoolName
        Port            = $HttpsPort
        Protocol        = "https"
    }
    if ($HostName) {
        $bindingParams["HostHeader"] = $HostName
    }
    New-Website @bindingParams | Out-Null
} else {
    Set-ItemProperty "IIS:\Sites\$SiteName" -Name "physicalPath" -Value $currentPath
    Set-ItemProperty "IIS:\Sites\$SiteName" -Name "applicationPool" -Value $AppPoolName
}

if ($EnableWindowsAuth) {
    Set-WebConfigurationProperty -Filter "/system.webServer/security/authentication/anonymousAuthentication" -PSPath "IIS:\" -Location $SiteName -Name "enabled" -Value $false
    Set-WebConfigurationProperty -Filter "/system.webServer/security/authentication/windowsAuthentication" -PSPath "IIS:\" -Location $SiteName -Name "enabled" -Value $true
}

Write-Host "IIS site '$SiteName' configured at '$currentPath' (AppPool='$AppPoolName', managedRuntimeVersion='')."
Write-Host "Next step: attach your TLS certificate binding in IIS Manager if not already bound, then run Deploy.ps1."
