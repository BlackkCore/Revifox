<#
.SYNOPSIS
  Builds the production-shaped verifier with one fixed MSVC linker, so two machines get the same bytes. The release build, CI and the second
  machine that compares the verifier all use this. It needs those C++ build tools installed.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ReleaseRoot, [Parameter(Mandatory)][string]$CatalogRoot)
$ErrorActionPreference = 'Stop'
$toolset = '14.44.35207'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$ReleaseRoot = (Resolve-Path -LiteralPath $ReleaseRoot).ProviderPath
$CatalogRoot = (Resolve-Path -LiteralPath $CatalogRoot).ProviderPath
$installer = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
$env:PATH = "$installer;$env:PATH"
$vs = & "$installer\vswhere.exe" -latest -products * -property installationPath
$set = cmd /c "`"$vs\VC\Auxiliary\Build\vcvarsall.bat`" x64 -vcvars_ver=$toolset >nul && set"
if ($LASTEXITCODE) { throw "MSVC $toolset was not found." }
foreach ($line in $set) { $name, $value = $line -split '=', 2; if ($name -in 'PATH', 'LIB', 'INCLUDE', 'LIBPATH', 'VCToolsVersion', 'VCToolsInstallDir') { Set-Item "env:$name" $value } }
if ($env:VCToolsVersion -ne $toolset) { throw "MSVC $toolset was asked for, but $env:VCToolsVersion was selected." }
Set-Location $repo
# No output or artifacts path: it would change the bytes.
dotnet publish tools/native-install/Revifox.NativeInstall.csproj -c Release -r win-x64 -warnaserror -m:1 --disable-build-servers -p:RestoreLockedMode=true `
    -p:NativeChannel=Production -p:ProductionRelease=true -p:IlcUseEnvironmentalTools=true "-p:ProductionReleaseRoot=$ReleaseRoot" "-p:ProductionCatalogRoot=$CatalogRoot"
if ($LASTEXITCODE) { throw 'The verifier did not build.' }
