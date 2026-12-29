# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

param(
    [string]$OutputDir = "beacon-deploy",
    [switch]$SkipPublish,
    [switch]$CreateZip
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$BeaconProj = Join-Path $ProjectRoot "src\AdaptX.Beacon\AdaptX.Beacon.csproj"
$PublishDir = Join-Path $ProjectRoot $OutputDir

if (-not $SkipPublish) {
    Write-Host "=== Publishing AdaptX.Beacon ===" -ForegroundColor Cyan
    dotnet publish $BeaconProj -c Release -o $PublishDir --nologo
    if ($LASTEXITCODE -ne 0) { throw "Publish failed" }
    Write-Host "Published to: $PublishDir" -ForegroundColor Green
}

Write-Host "=== Copying VC++ redist DLLs ===" -ForegroundColor Cyan
$vcDlls = @("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll")
$sys32 = [Environment]::SystemDirectory
foreach ($dll in $vcDlls) {
    $src = Join-Path $sys32 $dll
    if (Test-Path $src) {
        Copy-Item -LiteralPath $src -Destination $PublishDir -Force
        Write-Host "  Copied: $dll" -ForegroundColor Green
    } else {
        Write-Host "  WARNING: $dll not found in $sys32" -ForegroundColor Yellow
    }
}

Write-Host "=== Copying wasmtime native DLL to app root ===" -ForegroundColor Cyan
$wasmtimeSrc = Join-Path $PublishDir "runtimes\win-x64\native\wasmtime.dll"
$wasmtimeDst = Join-Path $PublishDir "wasmtime.dll"
if ((Test-Path $wasmtimeSrc) -and -not (Test-Path $wasmtimeDst)) {
    Copy-Item -LiteralPath $wasmtimeSrc -Destination $wasmtimeDst -Force
    Write-Host "  Copied: wasmtime.dll to app root" -ForegroundColor Green
}

Write-Host "=== Cleaning up ===" -ForegroundColor Cyan
# Remove stale publish variant subdirs from previous runs
foreach ($stale in @("publish", "publish-fdd")) {
    $p = Join-Path $PublishDir $stale
    if (Test-Path $p) { Remove-Item -LiteralPath $p -Recurse -Force; Write-Host "  Removed stale: $stale" -ForegroundColor Green }
}
# Remove PDB files
Remove-Item -LiteralPath $PublishDir -Filter "*.pdb" -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "  Removed: PDB files" -ForegroundColor Green
# Remove non-Windows runtimes (handled by MSBuild target, but double-check)
$nonWindows = @("linux-arm64","linux-x64","osx-arm64","osx-x64","win-arm64")
foreach ($rid in $nonWindows) {
    $dir = Join-Path $PublishDir "runtimes\$rid"
    if (Test-Path $dir) { Remove-Item -LiteralPath $dir -Recurse -Force; Write-Host "  Removed runtimes: $rid" -ForegroundColor Green }
}

Write-Host "=== Publish output ===" -ForegroundColor Cyan
Get-ChildItem -LiteralPath $PublishDir | Select-Object Name, Length | Format-Table -AutoSize

if ($CreateZip) {
    $zipPath = Join-Path $ProjectRoot "beacon-deploy.zip"
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($PublishDir, $zipPath)
    Write-Host "Created: $zipPath ($((Get-Item $zipPath).Length / 1MB -as [int]) MB)" -ForegroundColor Green
}

Write-Host "=== Done! ===" -ForegroundColor Cyan
Write-Host "Deploy folder: $PublishDir" -ForegroundColor Green
Write-Host "Upload contents to your hosting server and set web.config for dotnet." -ForegroundColor Yellow
