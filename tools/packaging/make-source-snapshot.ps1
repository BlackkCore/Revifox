<#
.SYNOPSIS
  Makes a clean, history-free public source snapshot (zip) of one commit with `git archive`, leaves out private workflow material, and fails if it finds personal paths, key material or text you list.
.DESCRIPTION
  The existing Git history is never part of the snapshot (an early commit contains a local profile path; owner decision D2). Pass anything that must not appear
  (your user name, e-mail) with -ForbiddenText; it is matched case-insensitively against every text file and every file name in the extracted tree.
#>
param(
    [string]$Commit = 'HEAD',
    [string]$ProductVersion,
    [string]$OutZip,
    [string[]]$ForbiddenText = @(),
    # Internal working records (verification logs, owner checklist, planning notes) stay out; docs the public README links to stay in.
    [string[]]$Exclude = @('REVIFOX-FINAL-AUDIT.md', 'docs/REVIFOX-*.md', 'docs/HANDOFF.md', 'docs/PROGRESS.md', 'docs/design/mockups', 'docs/superpowers', '.superpowers',
        'docs/verification', 'docs/rc1/OWNER-CHECKLIST.md', 'docs/gate-test', 'docs/perf', 'docs/screenshots', 'docs/releases', 'docs/packaging/installer-decision.md', 'docs/design/m5-ui.md',
        'tools/gate-test/*.json')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$ProductVersion = & (Join-Path $PSScriptRoot 'product-version.ps1') -Version $ProductVersion
$sha = (& git -C $repoRoot rev-parse $Commit).Trim()
if (-not $OutZip) { $OutZip = Join-Path $repoRoot "artifacts\release\$ProductVersion\Revifox-$ProductVersion-source.zip" }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("revifox-snapshot-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $pathspec = @('.') + ($Exclude | ForEach-Object { ":(exclude)$_" })
    $archive = Join-Path $tmp 'src.zip'
    # SOURCE-COMMIT stands in for the missing history: the packaging scripts stamp builds with it.
    & git -C $repoRoot archive --format=zip --prefix='Revifox/' "--add-virtual-file=Revifox/SOURCE-COMMIT:$sha" -o $archive $sha -- @pathspec
    if ($LASTEXITCODE -ne 0) { throw 'git archive failed' }
    $tree = Join-Path $tmp 'tree'
    Expand-Archive -LiteralPath $archive -DestinationPath $tree

    $problems = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath (Join-Path $tree 'Revifox\SOURCE-COMMIT'))) { $problems.Add('SOURCE-COMMIT is not beside Revifox.sln') }
    foreach ($reqDoc in @('LICENSE', 'LICENSE-EXCEPTION.txt', 'THIRD-PARTY-NOTICES.txt', 'licenses\README.txt', 'licenses\MICROSOFT-DOTNET-LIBRARY-LICENSE.txt', 'licenses\MICROSOFT-WINDOWS-SDK-LICENSE.txt')) {
        if (-not (Test-Path -LiteralPath (Join-Path $tree "Revifox\$reqDoc") -PathType Leaf)) { $problems.Add("missing license document: $reqDoc") }
    }
    $allowedUsers = '^(Demo|someone|someoneelse|otherperson|other|Bob|fakeuser|alice|attacker|Public|Default|SOMEON|All|x|name)$'
    foreach ($f in Get-ChildItem -LiteralPath $tree -Recurse -File) {
        $rel = $f.FullName.Substring($tree.Length + 1)
        if ($f.Extension -in '.pfx', '.pvk', '.key', '.pem', '.snk', '.p12', '.pk8', '.password') { $problems.Add("key-like file: $rel") }
        foreach ($t in $ForbiddenText) { if ($rel -like "*$t*") { $problems.Add("forbidden text in file name: $rel") } }
        if ($f.Length -gt 5MB) { continue }
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        if ($bytes -contains 0) { continue } # binary
        $text = [Text.Encoding]::UTF8.GetString($bytes)
        if ($text -match 'BEGIN (RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY') { $problems.Add("private key block: $rel") }
        foreach ($m in [regex]::Matches($text, '(?i)[A-Z]:[\\/]{1,2}Users[\\/]{1,2}([A-Za-z0-9_.-]+)')) { if ($m.Groups[1].Value -notmatch $allowedUsers) { $problems.Add("personal path '$($m.Value)': $rel") } }
        foreach ($t in $ForbiddenText) { if ($text.IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $problems.Add("forbidden text in ${rel}") } }
    }
    if ($problems.Count) { $problems | Sort-Object -Unique | ForEach-Object { Write-Host "FAIL $_" }; throw "Snapshot refused: $($problems.Count) problem(s)." }

    New-Item -ItemType Directory -Path (Split-Path -Parent $OutZip) -Force | Out-Null
    Copy-Item -LiteralPath $archive -Destination $OutZip -Force
    $hash = (Get-FileHash -LiteralPath $OutZip -Algorithm SHA256).Hash.ToLowerInvariant()
    $files = @(Get-ChildItem -LiteralPath $tree -Recurse -File).Count
    $sums = Join-Path (Split-Path -Parent $OutZip) 'SHA256SUMS.txt'
    if (Test-Path -LiteralPath $sums) {
        $lines = @(Get-Content -LiteralPath $sums | Where-Object { $_ -notlike "*  $(Split-Path -Leaf $OutZip)" }) + "$hash  $(Split-Path -Leaf $OutZip)"
        [System.IO.File]::WriteAllLines($sums, $lines, (New-Object System.Text.UTF8Encoding($false)))
    }
    Write-Host "Source snapshot of $sha : $OutZip ($files files, no history)"; Write-Host "$hash  $(Split-Path -Leaf $OutZip)"
}
finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
