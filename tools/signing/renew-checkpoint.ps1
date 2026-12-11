<#
.SYNOPSIS
  Signs the next trust checkpoint from the last published one: a renewal, and optionally a revocation. Nothing is carried down or dropped.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Signer,       # catalog-sign.dll
    [Parameter(Mandatory)][string]$ReleaseKey,
    [Parameter(Mandatory)][string]$Previous,     # the published checkpoint with the highest sequence
    [Parameter(Mandatory)][string]$Output,
    [string]$RevokeRelease,
    [string]$RevokeVerifier,
    [string]$MinVersion
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$old = (Get-Content -Raw -LiteralPath $Previous | ConvertFrom-Json).payload
$extra = @()
if ($RevokeRelease) { $extra += '--revoke-release', $RevokeRelease }
if ($RevokeVerifier) { $extra += '--revoke-verifier', $RevokeVerifier }
if ($MinVersion) { $extra += '--min-version', $MinVersion }
# The sequence is the signing time, so a stale or replaced "previous" file cannot produce a sequence already used.
dotnet $Signer checkpoint --profile Production --release-key $ReleaseKey --previous $Previous --sequence ([Math]::Max($now, [long]$old.sequence + 1)) --issued $now @extra --out $Output
