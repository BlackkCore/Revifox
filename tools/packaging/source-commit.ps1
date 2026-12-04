# The commit being built: from Git in a checkout, from SOURCE-COMMIT in an exported source archive (which has no history).
param([Parameter(Mandatory = $true)][string]$RepoRoot)

$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath (Join-Path $RepoRoot '.git')) { return (& git -C $RepoRoot rev-parse HEAD).Trim() }
$recorded = Join-Path $RepoRoot 'SOURCE-COMMIT'
if (Test-Path -LiteralPath $recorded) { return (Get-Content -Raw -LiteralPath $recorded).Trim() }
return 'unknown'
