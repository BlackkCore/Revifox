<#
.SYNOPSIS
  Writes Revifox-Setup-x64.exe: the setup program followed by the five release files it installs, in the order tools\setup\Package.cs reads them.
  The payload, by far the largest, is gzipped; the verifier checks the unpacked bytes against the signed release.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Program,
    [Parameter(Mandatory)][string]$Verifier,
    [Parameter(Mandatory)][string]$Checkpoint,
    [Parameter(Mandatory)][string]$Release,
    [Parameter(Mandatory)][string]$InnerManifest,
    [Parameter(Mandatory)][string]$Payload,
    [Parameter(Mandatory)][string]$Out
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$stream = [IO.FileStream]::new($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out), [IO.FileMode]::Create)
try {
    $lengths = [Collections.Generic.List[long]]::new()
    foreach ($path in $Program, $Verifier, $Checkpoint, $Release, $InnerManifest, $Payload) {
        $start = $stream.Position
        $in = [IO.File]::OpenRead((Resolve-Path -LiteralPath $path).ProviderPath)
        try {
            if ($path -eq $Payload) {
                $gzip = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionLevel]::SmallestSize, $true)
                try { $in.CopyTo($gzip) } finally { $gzip.Dispose() }
            }
            else { $in.CopyTo($stream) }
        }
        finally { $in.Dispose() }
        $lengths.Add($stream.Position - $start)
    }
    # The program's own length is not recorded: it is whatever precedes the five files.
    foreach ($length in $lengths | Select-Object -Skip 1) { $stream.Write([BitConverter]::GetBytes($length), 0, 8) }
    $magic = [Text.Encoding]::ASCII.GetBytes('RVFXSET1')
    $stream.Write($magic, 0, $magic.Length)
}
finally { $stream.Dispose() }
