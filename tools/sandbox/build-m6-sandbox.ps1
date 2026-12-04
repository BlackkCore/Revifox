[CmdletBinding()]
param(
    [string]$OutRoot = (Join-Path $env:TEMP 'revifox-m6-sandbox')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$project = Join-Path $repoRoot 'tools\sandbox-test\Revifox.SandboxTest.csproj'
$buildDir = Join-Path $OutRoot 'build'
$wsbPath = Join-Path $OutRoot 'launch-m6-sandbox.wsb'

if (Test-Path $buildDir) {
    Remove-Item -LiteralPath $buildDir -Recurse -Force
}
New-Item -ItemType Directory -Path $buildDir -Force | Out-Null

Write-Host "Publishing self-contained Sandbox-only validation build to $buildDir ..."
dotnet publish $project -c Release -r win-x64 --self-contained true -p:RevifoxSandboxValidation=true -o $buildDir --nologo
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed with exit code $LASTEXITCODE"
}

$exePath = Join-Path $buildDir 'Revifox.SandboxTest.exe'
$labFixturePath = Join-Path $buildDir 'fixtures\disable-transparency-effects.sandbox-lab.json'
if (-not (Test-Path $exePath)) { throw "Expected executable missing: $exePath" }
if (-not (Test-Path $labFixturePath)) { throw "Expected Sandbox lab fixture missing: $labFixturePath" }

$escapedBuildDir = [System.Security.SecurityElement]::Escape($buildDir)
$wsb = @"
<Configuration>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Enable</ClipboardRedirection>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$escapedBuildDir</HostFolder>
      <SandboxFolder>C:\RevifoxSandboxTest</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd.exe /k C:\RevifoxSandboxTest\Revifox.SandboxTest.exe</Command>
  </LogonCommand>
</Configuration>
"@

[System.IO.File]::WriteAllText($wsbPath, $wsb, (New-Object System.Text.UTF8Encoding($false)))

# Self-verify generated .wsb shares ONLY the build folder, read-only.
[xml]$parsed = Get-Content -LiteralPath $wsbPath -Raw
$folders = @($parsed.Configuration.MappedFolders.MappedFolder)
if ($folders.Count -ne 1 -or $folders[0].HostFolder -ne $buildDir -or $folders[0].ReadOnly -ne 'true') {
    throw "Generated .wsb failed read-only single-folder verification."
}

Write-Host "Ready."
Write-Host "  Self-contained build: $buildDir"
Write-Host "  Sandbox launcher:     $wsbPath"
