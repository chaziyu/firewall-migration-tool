param(
    [Parameter(Mandatory = $true)][ValidatePattern('^v[0-9]+\.[0-9]+\.[0-9]+$')][string]$Tag,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-f]{40}$')][string]$Commit,
    [Parameter(Mandatory = $true)][string]$Repository,
    [string]$ArtifactDirectory = "release-assets"
)

$ErrorActionPreference = "Stop"
$assets = @(Get-ChildItem -LiteralPath $ArtifactDirectory -File)
if (-not ($assets.Name -match '^FirewallMigrationTool-Setup-.+\.exe$') -or
    -not (Test-Path -LiteralPath (Join-Path $ArtifactDirectory "SHA256SUMS.txt.sig") -PathType Leaf)) {
    throw "Verified installer, checksum manifest, or signature is missing."
}

$null = git ls-remote --exit-code --tags "https://github.com/$Repository.git" "refs/tags/$Tag" 2>$null
$tagLookupStatus = $LASTEXITCODE
if ($tagLookupStatus -eq 0) {
    throw "Release tag already exists: $Tag"
}
if ($tagLookupStatus -ne 2) { throw "Could not verify whether release tag $Tag already exists." }

$env:GH_REPO = $Repository
$files = @($assets | ForEach-Object { $_.FullName })
gh release create $Tag @files --target $Commit --title $Tag --generate-notes
if ($LASTEXITCODE -ne 0) { throw "GitHub Release creation failed for $Tag." }
