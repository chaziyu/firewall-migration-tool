$ErrorActionPreference = "Stop"
$client = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
$locations = @(
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$client",
    "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$client",
    "HKCU:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$client"
)
$runtime = $null
foreach ($location in $locations) {
    $runtime = (Get-ItemProperty -LiteralPath $location -Name pv -ErrorAction SilentlyContinue).pv
    if ($runtime -and $runtime -ne "0.0.0.0") { break }
}
if (-not $runtime -or $runtime -eq "0.0.0.0") {
    throw "WebView2 Evergreen Runtime is required for packaged desktop acceptance."
}
Write-Host "WebView2 Evergreen Runtime $runtime is available."
