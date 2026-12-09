$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$build_dir = Join-Path $PSScriptRoot 'build'
$vendor_dir = Join-Path $build_dir 'vendor'
$msi = Join-Path $build_dir 'amneziawg-amd64-3.1.0.msi'
$expected_hash = 'A1B48EA8699CD347832A3691D832004574EF8AD65BCF887611AC8ACB99B7DE8B'
$upstream = 'https://github.com/amnezia-vpn/amneziawg-windows-client'
New-Item -ItemType Directory -Force $build_dir | Out-Null
if (-not (Test-Path -LiteralPath $msi)) {
    Invoke-WebRequest "$upstream/releases/download/3.1.0/amneziawg-amd64-3.1.0.msi" -OutFile $msi
}
if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -ne $expected_hash) {
    throw "AmneziaWG MSI SHA-256 mismatch. File: $msi"
}

$seven_zip = (Get-Command 7z.exe -ErrorAction SilentlyContinue).Source
if (-not $seven_zip) { $seven_zip = Join-Path $env:ProgramFiles '7-Zip\7z.exe' }
if (-not (Test-Path -LiteralPath $seven_zip)) { throw '7-Zip is required to extract the vendor MSI.' }
& $seven_zip x $msi "-o$vendor_dir" -y | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not extract the AmneziaWG MSI.' }
foreach ($file in 'amneziawg.exe', 'awg.exe', 'wintun.dll') {
    $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $vendor_dir $file)
    if ($signature.Status -ne 'Valid') { throw "Invalid Authenticode signature: $file ($($signature.Status))" }
}

$cmake = (Get-Command cmake.exe -ErrorAction SilentlyContinue).Source
if (-not $cmake) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    $cmake = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
}
& $cmake -S $PSScriptRoot -B $build_dir -A x64 "-DAWG_VENDOR_DIR=$vendor_dir"
if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed.' }
& $cmake --build $build_dir --config Release
if ($LASTEXITCODE -ne 0) { throw 'Windows client build failed.' }
