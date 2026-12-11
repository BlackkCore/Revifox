<#
.SYNOPSIS
  Signs the fix list and proves the result verifies, with the same verifier code the app runs.
.DESCRIPTION
  With -RootKey: a complete signed catalog (catalog, key list, manifest, revocations, timestamp) for catalog\signed, checked by the production gate.
  Without it: only fresh freshness files (timestamp, revocations) over an already published catalog (-PublishedDirectory).
  Versions are the signing time, so they only ever go up. Revocations are cumulative: -CurrentRevocations carries the published ones forward.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Signer,          # catalog-sign.dll
    [Parameter(Mandatory)][string]$CatalogKey,
    [Parameter(Mandatory)][string]$RootPublic,      # hex file of the catalog root public key
    [Parameter(Mandatory)][string]$OutDirectory,    # must not exist
    [string]$RootKey,
    [string]$PublishedDirectory,
    [string]$CurrentRevocations,
    [string[]]$Revoke = @()                         # entry-id:Unsafe|Broken|Superseded|Incompatible:StopOffering|RecommendUndo
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$version = ([xml](Get-Content -Raw (Join-Path $repo 'Directory.Build.props'))).Project.PropertyGroup.Version -split '-' | Select-Object -First 1
if (Test-Path -LiteralPath $OutDirectory) { throw "Use a fresh output folder: $OutDirectory" }
if (-not $RootKey -and -not $PublishedDirectory) { throw 'Give -RootKey (a full catalog) or -PublishedDirectory (freshness only).' }
$out = (New-Item -ItemType Directory -Path $OutDirectory).FullName
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

$entries = @(); $listVersion = $now
if ($CurrentRevocations) {
    $current = (Get-Content -Raw -LiteralPath $CurrentRevocations | ConvertFrom-Json).payload
    $entries = @($current.entries | ForEach-Object { "$($_.entryId):$($_.reason):$($_.action)" })
    $listVersion = [Math]::Max($now, [long]$current.version + 1)
}
$entries = @(@($entries) + @($Revoke) | Where-Object { $_ } | Select-Object -Unique)
$entryArgs = @(foreach ($entry in $entries) { '--entry'; $entry })

if ($RootKey) {
    $key = [Security.Cryptography.ECDsa]::Create()
    $key.ImportFromPem((Get-Content -Raw -LiteralPath $CatalogKey))
    $public = Join-Path $out 'catalog-key.hex'
    [IO.File]::WriteAllText($public, [Convert]::ToHexStringLower($key.ExportSubjectPublicKeyInfo()))
    dotnet $Signer assemble --entries (Join-Path $repo 'catalog\entries') --version $now --out (Join-Path $out 'catalog.json')
    dotnet $Signer keylist --root-key $RootKey --catalog-public $public --version $now --not-before ($now - 3600) --expires ($now + 365 * 86400) --out (Join-Path $out 'keylist.json')
    dotnet $Signer manifest --catalog-key $CatalogKey --catalog (Join-Path $out 'catalog.json') --out (Join-Path $out 'manifest.json')
    Remove-Item -LiteralPath $public
}
else {
    foreach ($name in 'catalog.json', 'keylist.json', 'manifest.json') { Copy-Item -LiteralPath (Join-Path $PublishedDirectory $name) -Destination $out }
}
dotnet $Signer revocations --catalog-key $CatalogKey --version $listVersion @entryArgs --out (Join-Path $out 'revocations.json')
dotnet $Signer timestamp --catalog-key $CatalogKey --manifest (Join-Path $out 'manifest.json') --revocations-version $listVersion --issued $now --expires ($now + 7 * 86400) --out (Join-Path $out 'timestamp.json')

$result = dotnet $Signer verify --dir $out --root-public $RootPublic --engine $version --now ($now + 60)
$result
if ($result -match '^warning:') { throw 'The signed files verify only with warnings; they must not be published.' }
