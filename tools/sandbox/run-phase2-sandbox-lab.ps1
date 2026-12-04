<#
.SYNOPSIS
  Phase 2: publishes the Sandbox lab, launches Windows Sandbox (payload read-only, networking disabled, one empty
  writable evidence folder), waits for the lab to finish, stops the Sandbox, and archives the evidence.
#>
[CmdletBinding()]
param(
    [string]$OutRoot = (Join-Path $env:TEMP 'revifox-phase2-sandbox-lab'),
    [string]$EvidenceDir = (Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path 'docs\verification\phase2'),
    [int]$TimeoutMinutes = 10
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$buildDir = Join-Path $OutRoot 'build'
$sink = Join-Path $OutRoot 'out'
$wsbPath = Join-Path $OutRoot 'launch.wsb'
foreach ($d in $buildDir, $sink) { if (Test-Path $d) { Remove-Item -LiteralPath $d -Recurse -Force }; New-Item -ItemType Directory -Path $d -Force | Out-Null }

dotnet publish (Join-Path $repoRoot 'tools\sandbox-lab\Revifox.SandboxLab.csproj') -c Release -r win-x64 --self-contained true -o $buildDir --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed ($LASTEXITCODE)" }
$exe = Join-Path $buildDir 'Revifox.SandboxLab.exe'

# Host guard must refuse (exit 4) before anything else.
& $exe | Out-Null
if ($LASTEXITCODE -ne 4) { throw "Host guard did not refuse with exit 4 (got $LASTEXITCODE)" }

$b = [System.Security.SecurityElement]::Escape($buildDir); $o = [System.Security.SecurityElement]::Escape($sink)
@"
<Configuration>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MappedFolders>
    <MappedFolder><HostFolder>$b</HostFolder><SandboxFolder>C:\RevifoxSandboxLab</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$o</HostFolder><SandboxFolder>C:\RevifoxOut</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>cmd.exe /c C:\RevifoxSandboxLab\Revifox.SandboxLab.exe</Command></LogonCommand>
</Configuration>
"@ | Set-Content -LiteralPath $wsbPath -Encoding utf8

Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList "`"$wsbPath`"" | Out-Null
Write-Host "Launched Windows Sandbox; waiting up to $TimeoutMinutes min..."
try {
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $deadline -and -not (Test-Path (Join-Path $sink 'DONE.txt'))) { Start-Sleep -Seconds 3 }
}
finally {
    try { foreach ($e in @((& wsb list --raw | ConvertFrom-Json).WindowsSandboxEnvironments)) { if ($e.Id) { & wsb stop --id $e.Id | Out-Null } } } catch { }
    Get-Process -Name 'WindowsSandboxClient','WindowsSandbox','WindowsSandboxServer','WindowsSandboxRemoteSession' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
$done = Join-Path $sink 'DONE.txt'
if (-not (Test-Path $done)) { throw "Lab did not finish within $TimeoutMinutes minutes; no evidence." }
New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
Copy-Item (Join-Path $sink 'evidence.txt') (Join-Path $EvidenceDir 'sandbox-matrix-evidence.txt') -Force
Write-Host "Lab result: $(Get-Content $done -Raw). Evidence: $EvidenceDir\sandbox-matrix-evidence.txt"
