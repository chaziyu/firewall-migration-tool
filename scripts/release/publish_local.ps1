param(
    [switch]$DryRun,
    [switch]$BuildOnly,
    [switch]$PublishOnly,
    [switch]$ReplaceExisting
)

$ErrorActionPreference = "Stop"
if ($BuildOnly -and $PublishOnly) {
    throw "Cannot specify both -BuildOnly and -PublishOnly."
}

$root = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    $python = "python"
}

function Invoke-Checked {
    param([string]$FilePath, [string[]]$Arguments)
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed ($LASTEXITCODE): $FilePath $($Arguments -join ' ')"
    }
}

function Assert-OutsideRepo {
    param([string]$CandidatePath, [string]$Label)
    if (-not $CandidatePath) { return }
    $resolved = (Resolve-Path -LiteralPath $CandidatePath).Path
    Invoke-Checked $python @(
        "-c",
        "from pathlib import Path; from scripts.release.validate_release import ensure_path_outside_repo; ensure_path_outside_repo(Path(r'$resolved'), Path(r'$root'), label='$Label')"
    )
}

Push-Location $root
try {
    $version = (& $python -c "from scripts.release.validate_release import read_project_version; print(read_project_version())").Trim()
    if ($LASTEXITCODE -ne 0 -or -not $version) {
        throw "Failed to read project version from pyproject.toml."
    }
    $tag = "v$version"
    $installerDir = Join-Path $root "installer"
    $installerPath = Join-Path $installerDir "FirewallMigrationTool-Setup-$version.exe"
    $checksumPath = Join-Path $installerDir "SHA256SUMS.txt"
    $sigPath = Join-Path $installerDir "SHA256SUMS.txt.sig"
    $metadataPath = Join-Path $installerDir "build\release-metadata.json"

    $sourceDirty = $false
    if ($BuildOnly) {
        Write-Host "==> [1-3/11] Running local build checks for $tag (dirty tree and unpushed commits allowed)..."
        $statusOutput = (& git status --porcelain)
        if ($LASTEXITCODE -ne 0) {
            throw "git status failed with exit code $LASTEXITCODE."
        }
        $sourceDirty = [bool]($statusOutput -and ($statusOutput -join "`n").Trim())
        if ($sourceDirty) {
            Write-Warning "Source working tree is dirty. This local build will be marked dirty and cannot be published via option 3."
        }
        Invoke-Checked $python @("scripts\release\validate_release.py", "--check-git", "--allow-dirty", "--version", $version)
        $commit = (& git rev-parse HEAD).Trim().ToLowerInvariant()
        if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') {
            throw "Failed to resolve local HEAD commit SHA."
        }
    } else {
        Write-Host "==> [1-3/11] Validating clean Git tree, remote main parity, and tag $tag..."
        $gitCheckArgs = @("scripts\release\validate_release.py", "--check-git", "--version", $version)
        if ($ReplaceExisting) { $gitCheckArgs += "--allow-existing-tag" }
        Invoke-Checked $python $gitCheckArgs
        $commit = (& git rev-parse HEAD).Trim().ToLowerInvariant()
        if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') {
            throw "Failed to resolve local HEAD commit SHA."
        }
    }

    if (-not $PublishOnly) {
        Write-Host "==> [4/11] Executing cached production build..."
        & (Join-Path $root "scripts\build\desktop.ps1") -Mode production
        if ($LASTEXITCODE -ne 0) {
            throw "Production desktop build failed with exit code $LASTEXITCODE."
        }
        $python = Join-Path $root ".venv\Scripts\python.exe"

        Write-Host "==> [5/11] Running packaged desktop smoke verification..."
        Invoke-Checked $python @("scripts\acceptance\desktop_smoke.py")

        Write-Host "==> [6/11] Validating launcher and installer versions..."
        Invoke-Checked $python @("scripts\desktop_version.py", "--verify", "installer\dist\FirewallMigrationTool\FirewallMigrationTool.exe")
        Invoke-Checked $python @("scripts\release\check_version.py", "--tag", $tag, "--installer", $installerPath)

        Write-Host "==> [7/11] Signing installer (if configured) and generating final SHA256SUMS.txt..."
        if ($env:FWMIGRATE_SIGNING_CERT_PATH) {
            Assert-OutsideRepo -CandidatePath $env:FWMIGRATE_SIGNING_CERT_PATH -Label "Authenticode certificate"
            $signtool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source
            if (-not $signtool) {
                $sdkSigntool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
                    Sort-Object FullName -Descending | Select-Object -First 1
                if ($sdkSigntool) { $signtool = $sdkSigntool.FullName }
            }
            if (-not $signtool) { throw "signtool.exe was not found for configured FWMIGRATE_SIGNING_CERT_PATH." }
            Invoke-Checked $signtool @("sign", "/f", $env:FWMIGRATE_SIGNING_CERT_PATH, "/p", $env:FWMIGRATE_SIGNING_CERT_PASSWORD, "/fd", "SHA256", "/tr", "http://timestamp.digicert.com", "/td", "SHA256", $installerPath)
            Invoke-Checked $signtool @("verify", "/pa", "/all", $installerPath)
        } else {
            Write-Host "    FWMIGRATE_SIGNING_CERT_PATH not set; skipping optional Authenticode signing."
        }
        Invoke-Checked $python @("scripts\release\generate_checksums.py", "--installer-dir", $installerDir)

        Write-Host "==> [8/11] Signing and verifying updater manifest..."
        $tempKeyLoaded = $false
        if (-not $env:UPDATE_MANIFEST_PRIVATE_KEY_PEM -and $env:UPDATE_MANIFEST_PRIVATE_KEY_PATH) {
            Assert-OutsideRepo -CandidatePath $env:UPDATE_MANIFEST_PRIVATE_KEY_PATH -Label "Updater manifest private key"
            $env:UPDATE_MANIFEST_PRIVATE_KEY_PEM = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $env:UPDATE_MANIFEST_PRIVATE_KEY_PATH).Path)
            $tempKeyLoaded = $true
        }
        try {
            if (-not $env:UPDATE_MANIFEST_PRIVATE_KEY_PEM) {
                if ($BuildOnly) {
                    Write-Host "    [build-only] UPDATE_MANIFEST_PRIVATE_KEY_PEM not set; skipping manifest signing."
                } elseif ($DryRun) {
                    Write-Host "    [dry-run] UPDATE_MANIFEST_PRIVATE_KEY_PEM not set; skipping manifest signing."
                } else {
                    throw "Missing UPDATE_MANIFEST_PRIVATE_KEY_PEM or UPDATE_MANIFEST_PRIVATE_KEY_PATH."
                }
            } else {
                Invoke-Checked $python @("scripts\release\sign_release_manifest.py")
            }
        } finally {
            if ($tempKeyLoaded) {
                Remove-Item Env:UPDATE_MANIFEST_PRIVATE_KEY_PEM -ErrorAction SilentlyContinue
            }
        }

        if ((Test-Path -LiteralPath $sigPath -PathType Leaf) -and (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
            $verifyDir = Join-Path $env:TEMP "fwmigrate-verify-manifest"
            New-Item -ItemType Directory -Force -Path $verifyDir | Out-Null
            $verifyExe = Join-Path $verifyDir "verify_release_manifest.exe"
            $verifyCpp = Join-Path $root "tests\tooling\verify_release_manifest.cpp"
            Invoke-Checked "cl.exe" @("/nologo", "/EHsc", "/std:c++17", "/Fe:$verifyExe", "/Fo:$verifyDir\\", $verifyCpp, "bcrypt.lib", "crypt32.lib")
            Push-Location $installerDir
            try {
                Invoke-Checked $verifyExe @()
            } finally {
                Pop-Location
            }
        }

        $writeMetadataArgs = @("scripts\release\validate_release.py", "--write-metadata", "--version", $version, "--commit", $commit, "--installer-dir", $installerDir, "--metadata", $metadataPath)
        if ($BuildOnly) { $writeMetadataArgs += "--allow-dirty" }
        if ($sourceDirty) { $writeMetadataArgs += "--dirty" }
        Invoke-Checked $python $writeMetadataArgs
    }

    $validateArgs = @("scripts\release\validate_release.py", "--validate-artifacts", "--version", $version, "--commit", $commit, "--installer-dir", $installerDir, "--metadata", $metadataPath)
    if ($BuildOnly) { $validateArgs += "--allow-dirty" }
    if (($DryRun -or $BuildOnly) -and -not (Test-Path -LiteralPath $sigPath -PathType Leaf)) {
        $validateArgs += "--no-signature"
    }
    Invoke-Checked $python $validateArgs

    if ($BuildOnly) {
        $dirtyLabel = if ($sourceDirty) { "dirty" } else { "clean" }
        Write-Host "Build-only local preparation completed for $tag ($commit, $dirtyLabel)."
        exit 0
    }

    if ($DryRun) {
        Write-Host "[dry-run] Would stage and verify GitHub Release $tag at $commit with:"
        if ($ReplaceExisting) { Write-Host "[dry-run] Would replace the existing prototype release and move the tag after validation." }
        Write-Host "  - $installerPath"
        Write-Host "  - $checksumPath"
        if (Test-Path -LiteralPath $sigPath -PathType Leaf) { Write-Host "  - $sigPath" }
        Write-Host "[dry-run] Would verify uploaded assets and publish $tag."
        exit 0
    }

    Write-Host "==> [9-11/11] Staging, verifying and publishing GitHub Release $tag..."
    $publishArgs = @("-m", "scripts.release.publish_local_release", "--version", $version, "--commit", $commit, "--installer-dir", $installerDir, "--metadata", $metadataPath)
    if ($ReplaceExisting) { $publishArgs += "--replace-existing" }
    Invoke-Checked $python $publishArgs
} finally {
    Pop-Location
}
