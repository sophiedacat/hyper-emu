param(
    [switch]$test,
    [switch]$dumpr,
    [switch]$clean
)

$ErrorActionPreference = "Stop"
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs_path = & $vswhere -latest -property installationPath
if (-not $vs_path) { throw "Visual Studio not found" }

$vcvars = Join-Path $vs_path "VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }

Push-Location $PSScriptRoot
try {
    $target = if ($clean) { "clean" } elseif ($dumpr) { "dumpr" } elseif ($test) { "all test" } else { "all" }
    cmd.exe /c "`"$vcvars`" >nul && nmake /nologo $target"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
