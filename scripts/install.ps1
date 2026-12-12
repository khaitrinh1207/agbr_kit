# Copyright 2026 Khai Trinh
# SPDX-License-Identifier: Apache-2.0
#
# Windows PowerShell installer for agbr-kit (static CLI binary with SHA256 verification).
# Usage:
#   irm https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.ps1 | iex
# Optional environment variables:
#   $env:AGBR_VERSION     = "v1.0.2" (default: latest release)
#   $env:AGBR_INSTALL_DIR = "$HOME\.local\bin"
#   $env:AGBR_REPO        = "khaitrinh1207/agbr_kit"

$ErrorActionPreference = "Stop"

$Repo = if ($env:AGBR_REPO) { $env:AGBR_REPO } else { "khaitrinh1207/agbr_kit" }
$InstallDir = if ($env:AGBR_INSTALL_DIR) { $env:AGBR_INSTALL_DIR } else { Join-Path $HOME ".local\bin" }

$ArchRaw = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
switch ($ArchRaw) {
    "x64"   { $Arch = "amd64" }
    "arm64" { $Arch = "arm64" }
    default { throw "Unsupported Windows architecture: $ArchRaw (supported: amd64, arm64)" }
}

$Version = $env:AGBR_VERSION
if (-not $Version) {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "agbr-kit-installer" }
    $Version = $Release.tag_name
}
if (-not $Version) {
    throw "Could not determine latest release tag for $Repo"
}

$AssetName = "agbr-kit-windows-$Arch.exe"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agbr-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $BinPath = Join-Path $TmpDir $AssetName
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "[agbr] Downloading $AssetName ($Version)..."
    Invoke-WebRequest -Uri "$BaseUrl/$AssetName" -OutFile $BinPath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match ("(^|\s|\*)" + [regex]::Escape($AssetName) + "$") } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Checksum entry for $AssetName not found in SHA256SUMS.txt"
    }
    $ExpectedHash = ($ExpectedLine -split '\s+')[0].Trim().ToLowerInvariant()
    $ActualHash = (Get-FileHash -Path $BinPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 verification failed for $AssetName (expected $ExpectedHash, got $ActualHash)"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestPath = Join-Path $InstallDir "agbr.exe"
    Move-Item -Path $BinPath -Destination $DestPath -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathParts = if ($UserPath) { $UserPath -split ';' } else { @() }
    if ($PathParts -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$InstallDir;$UserPath" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$InstallDir;$env:Path"
        Write-Host "[agbr] Added $InstallDir to user PATH (open a new shell if needed)."
    }

    Write-Host "[agbr] Installed $DestPath ($Version, SHA-256 verified)."
    & $DestPath version
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
