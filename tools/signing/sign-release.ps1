<#
.SYNOPSIS
  Signs the layouts build-release.ps1 produced and assembles the release folder. Run it with a verifier you rebuilt and compared.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Signer,            # catalog-sign.dll
    [Parameter(Mandatory)][string]$ReleaseKey,
    [Parameter(Mandatory)][string]$OutRoot,           # the folder build-release.ps1 wrote
    [Parameter(Mandatory)][string]$KeyList,           # the signed key list that ships; it names the catalog key
    [Parameter(Mandatory)][string]$Revision,
    [Parameter(Mandatory)][string]$ExpectedVerifierSha256,
    [Parameter(Mandatory)][string]$PreviousCheckpoint, # a file, or 'none' for the first release ever
    [string]$PreviousReleasePublic,                   # only when the release key was replaced
    [long]$Epoch = 1
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$version = & (Join-Path $repo 'tools\packaging\product-version.ps1')
$verifier = Join-Path $OutRoot 'assets\Revifox.NativeInstall.exe'
if ((Get-FileHash -LiteralPath $verifier).Hash -ne $ExpectedVerifierSha256.Trim()) {
    throw 'The built verifier is not the one that was compared on the second machine. Nothing was signed.'
}
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$sequence = $now
$extra = @()
if ($PreviousCheckpoint -ne 'none') { $sequence = [Math]::Max($now, [long](Get-Content -Raw -LiteralPath $PreviousCheckpoint | ConvertFrom-Json).payload.sequence + 1) }
if ($PreviousReleasePublic) { $extra += '--previous-release-public', $PreviousReleasePublic }
$catalogPublic = Join-Path $OutRoot 'catalog-key.hex'
[IO.File]::WriteAllText($catalogPublic, (Get-Content -Raw -LiteralPath $KeyList | ConvertFrom-Json).payload.catalogPublicKey)
$bundle = Join-Path $OutRoot 'signed-bundle'
dotnet $Signer native-lab --profile Production --full (Join-Path $OutRoot 'layout\full') --helper (Join-Path $OutRoot 'layout\helper') --verifier $verifier `
    --release-key $ReleaseKey --catalog-public $catalogPublic --architecture X64 --version $version --revision $Revision --epoch $Epoch `
    --monotonic $now --sequence $sequence --issued $now --interpreter-version ($version -split '-')[0] --previous-checkpoint $PreviousCheckpoint @extra --out $bundle
& (Join-Path $repo 'tools\packaging\build-release.ps1') -OutRoot $OutRoot -ProductVersion $version -SignedBundle $bundle
