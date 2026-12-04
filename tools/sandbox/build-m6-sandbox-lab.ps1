[CmdletBinding()]
param(
    [string]$OutRoot = (Join-Path $env:TEMP 'revifox-m6-sandbox-lab')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$project = Join-Path $repoRoot 'tools\sandbox-lab\Revifox.SandboxLab.csproj'
$buildDir = Join-Path $OutRoot 'build'
$wsbPath = Join-Path $OutRoot 'launch-m6-sandbox-lab.wsb'

if (Test-Path $buildDir) {
    Remove-Item -LiteralPath $buildDir -Recurse -Force
}
New-Item -ItemType Directory -Path $buildDir -Force | Out-Null

Write-Host "Publishing self-contained M6 Windows Sandbox lab to $buildDir ..."
dotnet publish $project -c Release -r win-x64 --self-contained true -o $buildDir --nologo
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed with exit code $LASTEXITCODE"
}

$exePath = Join-Path $buildDir 'Revifox.SandboxLab.exe'
if (-not (Test-Path $exePath)) { throw "Expected executable missing: $exePath" }

$escapedBuildDir = [System.Security.SecurityElement]::Escape($buildDir)
$wsb = @"
<Configuration>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Enable</ClipboardRedirection>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$escapedBuildDir</HostFolder>
      <SandboxFolder>C:\RevifoxSandboxLab</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd.exe /c C:\RevifoxSandboxLab\Revifox.SandboxLab.exe</Command>
  </LogonCommand>
</Configuration>
"@

[System.IO.File]::WriteAllText($wsbPath, $wsb, (New-Object System.Text.UTF8Encoding($false)))

# Self-verify generated .wsb shares ONLY the build folder, read-only, with networking disabled.
[xml]$parsed = Get-Content -LiteralPath $wsbPath -Raw
$folders = @($parsed.Configuration.MappedFolders.MappedFolder)
if ($folders.Count -ne 1 -or $folders[0].HostFolder -ne $buildDir -or $folders[0].ReadOnly -ne 'true') {
    throw "Generated .wsb failed read-only single-folder verification."
}
if ($parsed.Configuration.Networking -ne 'Disable') {
    throw "Generated .wsb must disable networking."
}

Write-Host "Ready."
Write-Host "  Self-contained build: $buildDir"
Write-Host "  Sandbox launcher:     $wsbPath"
