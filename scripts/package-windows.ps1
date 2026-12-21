param(
    [Parameter(Mandatory = $true)]
    [string]$QtRoot,
    [Parameter(Mandatory = $true)]
    [string]$SodiumRoot,
    [string]$Generator = "Ninja"
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$work = Join-Path $repo "build-windows"
$portable = Join-Path $work "Pereklik-Windows-x64"
$archive = Join-Path $work "Pereklik-Windows-x64.zip"

function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program exited with code $LASTEXITCODE" }
}

$QtRoot = (Resolve-Path $QtRoot).Path
$SodiumRoot = (Resolve-Path $SodiumRoot).Path
Invoke-Checked "cmake" @("-S", $repo, "-B", $work, "-G", $Generator, "-DLINEA_CLIENT_ONLY=ON", "-DBUILD_TESTING=OFF",
    "-DCMAKE_PREFIX_PATH=$QtRoot", "-DSODIUM_INCLUDE_DIR=$SodiumRoot/include",
    "-DSODIUM_LIBRARY=$SodiumRoot/lib/libsodium.a", "-DCMAKE_BUILD_TYPE=Release")
Invoke-Checked "cmake" @("--build", $work, "--config", "Release", "--target", "Linea")
$executable = Join-Path $work "Release/Pereklik.exe"
if (!(Test-Path $executable)) { $executable = Join-Path $work "Pereklik.exe" }
if (!(Test-Path $executable)) { throw "Pereklik.exe was not built" }

$packageDirectory = Join-Path $portable ([Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $packageDirectory -Force | Out-Null
Copy-Item $executable (Join-Path $packageDirectory "Pereklik.exe")
Copy-Item (Join-Path $PSScriptRoot "Windows-README.txt") (Join-Path $packageDirectory "Readme.txt")
Copy-Item (Join-Path $PSScriptRoot "Linea-diagnostics.cmd") $packageDirectory
Invoke-Checked (Join-Path $QtRoot "bin/windeployqt.exe") @("--release",
    (Join-Path $packageDirectory "Pereklik.exe"))
Compress-Archive -Path (Join-Path $packageDirectory "*") -DestinationPath $archive -Force
Write-Host $archive
