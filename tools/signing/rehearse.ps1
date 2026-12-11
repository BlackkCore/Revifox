<#
.SYNOPSIS
  Runs the production signing scripts end to end with DISPOSABLE keys, over a candidate built by prepare-production-shaped-candidate.ps1.
  Release signing, checkpoint renewal, verifier revocation, key replacement, catalog freshness and catalog revocation. No GitHub secret is used.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Candidate,  # the candidate's -OutputDirectory
    [Parameter(Mandatory)][string]$KeyRoot     # the candidate's -OfflineKeyDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$keys = (Get-ChildItem -LiteralPath $KeyRoot -Directory | Select-Object -First 1).FullName
$release = Join-Path $Candidate 'release'
$package = Join-Path $Candidate 'package'
$work = (New-Item -ItemType Directory -Path (Join-Path $Candidate 'rehearsal')).FullName
$signer = Join-Path $Candidate 'build\bin\catalog-sign\release\catalog-sign.dll'
$assets = Join-Path $release 'assets'
$verifierHash = (Get-FileHash -LiteralPath (Join-Path $assets 'Revifox.NativeInstall.exe')).Hash
function Step([string]$name) { Write-Host "==> $name" }
function MustFail([string]$name, [scriptblock]$body) {
    $accepted = $true
    try { & $body | Out-Null } catch { $accepted = $false }
    if ($accepted) { throw "$name was accepted." }
    Write-Host "==> refused as required: $name"
}
function Sequence([string]$file) { [long](Get-Content -Raw -LiteralPath $file | ConvertFrom-Json).payload.sequence }

Step 'release signing refuses a verifier that was not compared'
MustFail 'a wrong verifier hash' { & "$PSScriptRoot\sign-release.ps1" -Signer $signer -ReleaseKey "$keys\release.pem" -OutRoot $release -KeyList "$Candidate\signed-catalog\keylist.json" -Revision (git -C $repo rev-parse HEAD) -ExpectedVerifierSha256 ('0' * 64) -PreviousCheckpoint none }

Step 'release signing, assembly and verification by the shipped verifier'
Remove-Item -LiteralPath (Join-Path $assets 'SHA256SUMS.txt')
& "$PSScriptRoot\sign-release.ps1" -Signer $signer -ReleaseKey "$keys\release.pem" -OutRoot $release -KeyList "$Candidate\signed-catalog\keylist.json" `
    -Revision (git -C $repo rev-parse HEAD) -ExpectedVerifierSha256 $verifierHash -PreviousCheckpoint "$package\bundle\checkpoint.json"
& "$PSScriptRoot\verify-release.ps1" -Assets $assets

Step 'checkpoint renewal'
$published = "$assets\checkpoint-x64.json"
& "$PSScriptRoot\renew-checkpoint.ps1" -Signer $signer -ReleaseKey "$keys\release.pem" -Previous $published -Output "$work\renewed.json"
if ((Sequence "$work\renewed.json") -le (Sequence $published)) { throw 'The renewed sequence did not go up.' }
Copy-Item -LiteralPath "$work\renewed.json" -Destination $published -Force
& "$PSScriptRoot\verify-release.ps1" -Assets $assets

Step 'a revoked release is refused by the verifier'
& "$PSScriptRoot\renew-checkpoint.ps1" -Signer $signer -ReleaseKey "$keys\release.pem" -Previous $published -Output "$work\revoked.json" -RevokeRelease (& "$repo\tools\packaging\product-version.ps1")
Copy-Item -LiteralPath "$work\revoked.json" -Destination $published -Force
MustFail 'a revoked release' { & "$PSScriptRoot\verify-release.ps1" -Assets $assets }

Step 'key replacement'
dotnet $signer keygen --private "$work\new-release.pem" --public "$work\new-release.hex" | Out-Null
MustFail 'a new key without naming the old one' { & "$PSScriptRoot\renew-checkpoint.ps1" -Signer $signer -ReleaseKey "$work\new-release.pem" -Previous $published -Output "$work\bad.json" }
dotnet $signer checkpoint --profile Production --release-key "$work\new-release.pem" --previous $published --previous-release-public "$keys\release.hex" --out "$work\replaced.json"
Copy-Item -LiteralPath "$work\replaced.json" -Destination $published -Force
MustFail 'a verifier built for the old key accepting the new one' { & "$PSScriptRoot\verify-release.ps1" -Assets $assets }

Step 'catalog freshness renewal and catalog revocation'
& "$PSScriptRoot\sign-catalog.ps1" -Signer $signer -CatalogKey "$keys\signer.pem" -RootPublic "$keys\catalog.hex" -PublishedDirectory "$Candidate\signed-catalog" `
    -CurrentRevocations "$Candidate\signed-catalog\revocations.json" -OutDirectory "$work\fresh" -Revoke 'disable-transparency-effects:Broken:StopOffering'
& "$PSScriptRoot\sign-catalog.ps1" -Signer $signer -CatalogKey "$keys\signer.pem" -RootPublic "$keys\catalog.hex" -PublishedDirectory "$work\fresh" `
    -CurrentRevocations "$work\fresh\revocations.json" -OutDirectory "$work\fresh-again"
$kept = (Get-Content -Raw "$work\fresh-again\revocations.json" | ConvertFrom-Json).payload.entries
if (@($kept).Count -ne 1) { throw 'A renewal dropped a revocation.' }
MustFail 'a catalog signed under another root' { & "$PSScriptRoot\sign-catalog.ps1" -Signer $signer -CatalogKey "$keys\signer.pem" -RootPublic "$keys\release.hex" -PublishedDirectory "$work\fresh" -OutDirectory "$work\wrong-root" }

Step 'full catalog signing passes the production gate'
& "$PSScriptRoot\sign-catalog.ps1" -Signer $signer -RootKey "$keys\catalog.pem" -CatalogKey "$keys\signer.pem" -RootPublic "$keys\catalog.hex" -OutDirectory "$work\full" -Revoke 'disable-transparency-effects:Unsafe:RecommendUndo'
dotnet $signer verify-production --dir "$work\full" --entries "$repo\catalog\entries" --root-public "$keys\catalog.hex" --release-root-public "$keys\release.hex" --engine (& "$repo\tools\packaging\product-version.ps1")

Step 'catalog lifecycle: sign, verify, tamper, expiry, wrong root'
& "$PSScriptRoot\rehearse-catalog.ps1"
if ($LASTEXITCODE) { throw 'The catalog rehearsal failed.' }
Write-Host 'Signing rehearsal passed.'
exit 0
