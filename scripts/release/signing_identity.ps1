$ErrorActionPreference = "Stop"
if (-not $env:FWMIGRATE_SIGNING_CERT_BASE64) {
    Write-Host "No Authenticode signing identity configured."
    exit 0
}

$pfxPath = Join-Path $env:RUNNER_TEMP "fwmigrate-release-signing.pfx"
try {
    $bytes = [Convert]::FromBase64String($env:FWMIGRATE_SIGNING_CERT_BASE64)
    [System.IO.File]::WriteAllBytes($pfxPath, $bytes)
    $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
        $pfxPath,
        $env:FWMIGRATE_SIGNING_CERT_PASSWORD,
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
    )
    try {
        if (-not $certificate.HasPrivateKey) { throw "Signing certificate has no private key." }
        $thumbprint = $certificate.Thumbprint.ToUpperInvariant()
    } finally {
        $certificate.Dispose()
    }

    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
        Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $signtool) { throw "Windows SDK signtool.exe was not found." }

    "FWMIGRATE_TRUSTED_PUBLISHER_SHA1=$thumbprint" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
    "FWMIGRATE_SIGNING_CERT_PATH=$pfxPath" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
    $signtool.DirectoryName | Out-File -FilePath $env:GITHUB_PATH -Encoding utf8 -Append
} catch {
    if (Test-Path -LiteralPath $pfxPath) { Remove-Item -LiteralPath $pfxPath -Force }
    throw
}
