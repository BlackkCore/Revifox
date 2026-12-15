<#
.SYNOPSIS
  The one source of the release version: Directory.Build.props <Version> (SemVer 2.0), unless a version is passed in.
.DESCRIPTION
  Windows Installer and assembly versions take only the numeric core; the full text is recorded next to it so a pre-release and its stable
  release can still be ordered.
#>
param([string]$Version)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Version) { $Version = "$(([xml](Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\..\Directory.Build.props'))).Project.PropertyGroup.Version)" }
# The same rule as Revifox.Core.SemanticVersion (no leading zeros), with Windows Installer's limits on the numeric core.
$id = '(0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)'
if ($Version -cnotmatch "^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,3})(-$id(\.$id)*)?$" -or [int]$Matches[1] -gt 255 -or [int]$Matches[2] -gt 255) { throw "Not a release version: '$Version'" }
$Version
