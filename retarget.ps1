[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$exe = "",
    [string]$profile = "",
    [string]$live = "",
    [int]$level = 19,
    [switch]$skip_build,
    [switch]$no_test
)

$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$tools_dir = Join-Path $PSScriptRoot "tools"

if ([string]::IsNullOrWhiteSpace($exe)) {
    $exe = (Read-Host "Path to decrypted Roblox EXE or payload.bin (file or folder)").Trim().Trim('"')
} else {
    $exe = $exe.Trim().Trim('"')
}

if ([string]::IsNullOrWhiteSpace($exe) -or -not (Test-Path $exe)) {
    throw "Path not found: $exe"
}

$resolved = (Resolve-Path $exe).Path
if (Test-Path $resolved -PathType Container) {
    $candidates = Get-ChildItem $resolved -Filter "*decrypted*.exe" | Sort-Object LastWriteTime -Descending
    if ($candidates.Count -eq 0) {
        $candidates = Get-ChildItem $resolved -Filter "*.exe" | Sort-Object LastWriteTime -Descending
    }
    if ($candidates.Count -eq 0) {
        $candidates = Get-ChildItem $resolved -Filter "*.bin" | Sort-Object LastWriteTime -Descending
    }
    if ($candidates.Count -eq 0) {
        throw "No .exe or .bin files found in folder: $resolved"
    }
    $exe_path = $candidates[0].FullName
    Write-Host "info   using $exe_path" -ForegroundColor DarkCyan
} else {
    $exe_path = $resolved
}

Write-Host "==> [1/4] make_payload.py" -ForegroundColor Cyan
python (Join-Path $tools_dir "make_payload.py") $exe_path --level $level
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> [2/4] gen_profile_cxx.py" -ForegroundColor Cyan
$is_bin = [System.IO.Path]::GetExtension($exe_path).Equals(".bin", [System.StringComparison]::OrdinalIgnoreCase)
if ($is_bin -and [string]::IsNullOrWhiteSpace($profile)) {
    Write-Host "info   skipping gen_profile_cxx.py (raw .bin input; keeping existing offsets.hxx and profile.hxx)" -ForegroundColor DarkCyan
} else {
    $gen_args = @()
    if (-not [string]::IsNullOrWhiteSpace($profile)) {
        $gen_args += (Resolve-Path $profile.Trim().Trim('"')).Path
        if (-not $is_bin) {
            $gen_args += "--exe"
            $gen_args += $exe_path
        }
    } else {
        $gen_args += $exe_path
    }
    if (-not [string]::IsNullOrWhiteSpace($live)) {
        $live_resolved = (Resolve-Path $live.Trim().Trim('"')).Path
        if (Test-Path $live_resolved -PathType Container) {
            $live_resolved = Join-Path $live_resolved "RobloxPlayerBeta.exe"
        }
        $gen_args += "--live"
        $gen_args += $live_resolved
    }
    python (Join-Path $tools_dir "gen_profile_cxx.py") @gen_args
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "==> [3/4] validate.py (pre-build)" -ForegroundColor Cyan
python (Join-Path $tools_dir "validate.py")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $skip_build) {
    Write-Host "==> [4/4] build.ps1" -ForegroundColor Cyan
    $build_script = Join-Path $root "build.ps1"
    & $build_script -clean
    if ($no_test) {
        & $build_script
    } else {
        & $build_script -test
    }

    Write-Host "==> validate.py (post-build)" -ForegroundColor Cyan
    python (Join-Path $tools_dir "validate.py")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "ok     retarget complete" -ForegroundColor Green
