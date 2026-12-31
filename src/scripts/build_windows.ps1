param(
    [string]$Python = "python",
    [switch]$SkipTests,
    [string]$SigningScript = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$venvPath = Join-Path $repoRoot ".venv-build"
if (Test-Path $venvPath) {
    Remove-Item $venvPath -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "[INFO] Creating build virtual environment..."
& $Python -m venv $venvPath
if ($LASTEXITCODE -ne 0) { throw "Build environment creation failed" }

$venvPython = Join-Path $venvPath "Scripts/python.exe"
if (-not (Test-Path $venvPython)) {
    throw "Virtual environment python not found: $venvPython"
}

Write-Host "[INFO] Installing build dependencies..."
& $venvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed" }
& $venvPython -m pip install -r requirements-dev.txt
if ($LASTEXITCODE -ne 0) { throw "Build dependency installation failed" }

if (-not $SkipTests) {
    Write-Host "[INFO] Running tests..."
    & $venvPython -m pytest
    if ($LASTEXITCODE -ne 0) { throw "Tests failed; refusing to build a release" }
}

if (Test-Path "build") {
    Remove-Item "build" -Recurse -Force
}
if (Test-Path "dist") {
    Remove-Item "dist" -Recurse -Force
}

Write-Host "[INFO] Verifying signed rclone release..."
& $venvPython scripts/stage_rclone.py
if ($LASTEXITCODE -ne 0) { throw "rclone staging failed" }
Write-Host "[INFO] Building ForensicPack.exe with PyInstaller..."
& $venvPython -m PyInstaller --noconfirm --clean ForensicPack.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

$exePath = Join-Path $repoRoot "dist/ForensicPack/ForensicPack.exe"
if (-not (Test-Path $exePath)) {
    throw "Build completed but executable was not found at $exePath"
}

$launchers = @(Get-ChildItem -LiteralPath (Split-Path -Parent $exePath) -File -Filter "*.exe")
if ($launchers.Count -ne 1 -or $launchers[0].Name -ne "ForensicPack.exe") {
    throw "Expected exactly one top-level launcher: ForensicPack.exe"
}
& $venvPython scripts/check_launcher_manifests.py $exePath
if ($LASTEXITCODE -ne 0) { throw "Launcher privilege manifest validation failed" }
& $venvPython scripts/stage_rclone.py --check-tools dist/ForensicPack/_internal/tools
if ($LASTEXITCODE -ne 0) { throw "Bundled rclone check failed" }

$bundledVersionPath = Join-Path $repoRoot "dist/ForensicPack/_internal/release_version.txt"
if (-not (Test-Path $bundledVersionPath)) { throw "Packaged release version is missing" }
$expectedVersion = (Get-Content "release_version.txt" -Raw).Trim()
if ((Get-Content $bundledVersionPath -Raw).Trim() -ne $expectedVersion) {
    throw "Packaged release version does not match source version"
}

if ($SigningScript) {
    $resolvedSigningScript = Resolve-Path $SigningScript -ErrorAction Stop
    Write-Host "[INFO] Running approved external code-signing hook..."
    & $resolvedSigningScript $exePath
    if ($LASTEXITCODE -ne 0) { throw "Code-signing hook failed with exit code $LASTEXITCODE" }
}

$hash = (Get-FileHash $exePath -Algorithm SHA256).Hash
Write-Host "[INFO] Executable SHA256: $hash"
Write-Host "[INFO] Build complete: $exePath"
