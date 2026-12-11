# Prints what the Native AOT verifier's bytes depend on, so a second machine can be matched to the build runner.
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath
"image        : $env:ImageOS $env:ImageVersion"
".NET SDK     : $(dotnet --version)"
"MSVC tools   : $((Get-ChildItem (Join-Path $vs 'VC\Tools\MSVC')).Name -join ', ')"
"Windows SDKs : $((Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\Lib").Name -join ', ')"
