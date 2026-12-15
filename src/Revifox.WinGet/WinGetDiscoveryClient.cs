using Revifox.Core;
namespace Revifox.WinGet;

/// <summary>Outcome of a read-only WinGet discovery operation.</summary>
public enum WinGetDiscoveryStatus
{
    Ok = 0,
    NotInstalled = 1,
    Offline = 2,
    AgreementRequired = 3,
    SourceUnverified = 4,
    Ambiguous = 5,
    Failed = 6,
    PackageNotFound = 7,
}

/// <summary>Reconciled install state of a discovered WinGet package against local inventory.</summary>
public enum WinGetPackageState
{
    Unknown = 0,
    NotInstalled = 1,
    InstalledCurrent = 2,
    UpdateAvailable = 3,
}

/// <summary>Installation scope reported by WinGet manifest metadata.</summary>
public enum WinGetInstallScope
{
    Unknown = 0,
    User = 1,
    Machine = 2,
}

/// <summary>One registered WinGet source with explicit official-trust classification.</summary>
public sealed record WinGetVerifiedSource(
    string Name,
    string Argument,
    bool IsOfficialTrusted);

/// <summary>Read-only discovered WinGet package bound to source, version, publisher, scope, and local state.</summary>
public sealed record WinGetDiscoveredPackage(
    string Id,
    string Name,
    string Version,
    string SourceName,
    string? Publisher,
    WinGetInstallScope Scope,
    WinGetPackageState State,
    string? InstalledVersion,
    string? AvailableVersion,
    string? InstallerSha256,
    bool SourceVerified);

/// <summary>Result of a read-only verified source search.</summary>
public sealed record WinGetSearchResult(
    WinGetDiscoveryStatus Status,
    string Query,
    string SourceName,
    IReadOnlyList<WinGetDiscoveredPackage> Packages,
    string Message)
{
    public bool ReadOnly => true;
}

/// <summary>Result of a read-only exact package inspection (<c>winget show --exact</c>).</summary>
public sealed record WinGetPackageDetailResult(
    WinGetDiscoveryStatus Status,
    WinGetDiscoveredPackage? Package,
    string Message)
{
    public bool ReadOnly => true;
}

/// <summary>
/// Read-only WinGet verified source search and package state discovery client.
/// Uses the single <see cref="IWinGetProcessRunner"/> boundary (no shell, no elevation, no silent agreement acceptance,
/// no install/update/remove mutation). Rejects unverified third-party sources and argument-like queries, and surfaces
/// missing WinGet, offline state, and agreement requirements honestly.
/// </summary>
public sealed class WinGetDiscoveryClient(IWinGetProcessRunner runner, TimeSpan? timeout = null)
{
    public const int MaxSearchResults = 25;
    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromSeconds(30);

    private static readonly Dictionary<string, string> OfficialSourcePrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["winget"] = "https://cdn.winget.microsoft.com/",
        ["msstore"] = "https://storeedgefd.dsx.mp.microsoft.com/",
    };

    public static bool IsOfficialSourceName(string? sourceName) =>
        !string.IsNullOrWhiteSpace(sourceName) && OfficialSourcePrefixes.ContainsKey(sourceName.Trim());

    public static bool IsOfficialSourceEndpoint(string sourceName, string argument) =>
        OfficialSourcePrefixes.TryGetValue(sourceName.Trim(), out var prefix)
        && argument.Trim().StartsWith(prefix, StringComparison.OrdinalIgnoreCase);

    public async Task<(WinGetDiscoveryStatus Status, IReadOnlyList<WinGetVerifiedSource> Sources)> ListSourcesAsync(
        CancellationToken ct = default)
    {
        var res = await runner.RunAsync(["source", "list", "--disable-interactivity"], _timeout, ct).ConfigureAwait(false);
        if (!res.Launched) return (WinGetDiscoveryStatus.NotInstalled, []);
        if (res.TimedOut) return (WinGetDiscoveryStatus.Failed, []);
        if (res.ExitCode != 0) return (ClassifyError(res.ExitCode, res.StdOut), []);

        var parsed = ParseSourceTable(res.StdOut);
        if (parsed is null) return (WinGetDiscoveryStatus.Failed, []);
        return (WinGetDiscoveryStatus.Ok, parsed);
    }

    public async Task<WinGetSearchResult> SearchAsync(
        string query,
        string sourceName = "winget",
        IReadOnlyList<WinGetPackage>? installedSnapshot = null,
        CancellationToken ct = default)
    {
        var cleanQuery = SanitizeQuery(query);
        if (cleanQuery is null)
            return new WinGetSearchResult(WinGetDiscoveryStatus.Failed, query ?? "", sourceName, [], RuntimeText.T("wg.invalidOrUnsafeSearch", "Invalid or unsafe search query."));

        if (!IsOfficialSourceName(sourceName))
            return new WinGetSearchResult(WinGetDiscoveryStatus.SourceUnverified, cleanQuery, sourceName, [],
                RuntimeText.T("wg.sourceIsNotAn", "Source '{0}' is not an official trusted WinGet source.", sourceName));

        var normalizedSource = sourceName.Trim();
        var sourceStatus = await VerifySourceAsync(normalizedSource, ct).ConfigureAwait(false);
        if (sourceStatus != WinGetDiscoveryStatus.Ok)
            return new WinGetSearchResult(sourceStatus, cleanQuery, normalizedSource, [], DescribeSourceStatus(sourceStatus));

        var res = await runner.RunAsync(
            ["search", "--query", cleanQuery, "--source", normalizedSource, "--count", MaxSearchResults.ToString(), "--disable-interactivity"],
            _timeout,
            ct).ConfigureAwait(false);

        if (!res.Launched)
            return new WinGetSearchResult(WinGetDiscoveryStatus.NotInstalled, cleanQuery, normalizedSource, [], RuntimeText.T("wg.windowsPackageManagerWinget", "Windows Package Manager (winget) is not installed."));
        if (res.TimedOut)
            return new WinGetSearchResult(WinGetDiscoveryStatus.Failed, cleanQuery, normalizedSource, [], RuntimeText.T("wg.wingetSearchTimedOut", "WinGet search timed out."));
        if (res.ExitCode == unchecked((int)0x8A150014))
            return new WinGetSearchResult(WinGetDiscoveryStatus.Ok, cleanQuery, normalizedSource, [], RuntimeText.T("wg.noMatchingPackages", "No matching packages."));
        if (res.ExitCode != 0)
        {
            var err = ClassifyError(res.ExitCode, res.StdOut);
            return new WinGetSearchResult(err, cleanQuery, normalizedSource, [], DescribeError(err, res.ExitCode));
        }

        var rows = ParseSearchTable(res.StdOut, normalizedSource);
        if (rows is null)
            return new WinGetSearchResult(WinGetDiscoveryStatus.Failed, cleanQuery, normalizedSource, [], RuntimeText.T("wg.wingetSearchOutputDid", "WinGet search output did not match the expected table format."));

        var installedMap = (installedSnapshot ?? [])
            .GroupBy(p => p.Id, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var packages = new List<WinGetDiscoveredPackage>(rows.Count);
        foreach (var row in rows)
        {
            var state = WinGetPackageState.NotInstalled;
            string? installedVer = null;
            string? availVer = null;
            if (installedMap.TryGetValue(row.Id, out var inv))
            {
                installedVer = inv.Version;
                availVer = inv.AvailableVersion;
                state = !string.IsNullOrWhiteSpace(inv.AvailableVersion)
                    ? WinGetPackageState.UpdateAvailable
                    : WinGetPackageState.InstalledCurrent;
            }
            else if (installedSnapshot is null)
            {
                state = WinGetPackageState.Unknown;
            }

            packages.Add(new WinGetDiscoveredPackage(
                Id: row.Id,
                Name: row.Name,
                Version: row.Version,
                SourceName: normalizedSource,
                Publisher: null,
                Scope: WinGetInstallScope.Unknown,
                State: state,
                InstalledVersion: installedVer,
                AvailableVersion: availVer,
                InstallerSha256: null,
                SourceVerified: true));
        }

        return new WinGetSearchResult(WinGetDiscoveryStatus.Ok, cleanQuery, normalizedSource, packages,
            RuntimeText.T("wg.foundPackageSFrom", "Found {0} package(s) from verified source '{1}'.", packages.Count, normalizedSource));
    }

    public async Task<WinGetPackageDetailResult> InspectPackageAsync(
        string packageId,
        string sourceName = "winget",
        IReadOnlyList<WinGetPackage>? installedSnapshot = null,
        CancellationToken ct = default)
    {
        if (!WinGetReader.IsPackageId(packageId))
            return new WinGetPackageDetailResult(WinGetDiscoveryStatus.Failed, null, RuntimeText.T("wg.invalidWingetPackageIdentifier", "Invalid WinGet package identifier."));

        if (!IsOfficialSourceName(sourceName))
            return new WinGetPackageDetailResult(WinGetDiscoveryStatus.SourceUnverified, null,
                RuntimeText.T("wg.sourceIsNotAn", "Source '{0}' is not an official trusted WinGet source.", sourceName));

        var normalizedSource = sourceName.Trim();
        var sourceStatus = await VerifySourceAsync(normalizedSource, ct).ConfigureAwait(false);
        if (sourceStatus != WinGetDiscoveryStatus.Ok)
            return new WinGetPackageDetailResult(sourceStatus, null, DescribeSourceStatus(sourceStatus));

        var res = await runner.RunAsync(
            ["show", "--id", packageId, "--exact", "--source", normalizedSource, "--disable-interactivity"],
            _timeout,
            ct).ConfigureAwait(false);

        if (!res.Launched)
            return new WinGetPackageDetailResult(WinGetDiscoveryStatus.NotInstalled, null, RuntimeText.T("wg.windowsPackageManagerWinget", "Windows Package Manager (winget) is not installed."));
        if (res.TimedOut)
            return new WinGetPackageDetailResult(WinGetDiscoveryStatus.Failed, null, RuntimeText.T("wg.wingetPackageInspectionTimed", "WinGet package inspection timed out."));
        if (res.ExitCode != 0)
        {
            var err = ClassifyError(res.ExitCode, res.StdOut);
            return new WinGetPackageDetailResult(err, null, DescribeError(err, res.ExitCode));
        }

        var detail = ParseShowOutput(res.StdOut, packageId, normalizedSource, installedSnapshot);
        if (detail is null)
            return new WinGetPackageDetailResult(WinGetDiscoveryStatus.Failed, null, RuntimeText.T("wg.unableToParseVerified", "Unable to parse verified package metadata from winget show."));

        return new WinGetPackageDetailResult(WinGetDiscoveryStatus.Ok, detail, RuntimeText.T("wg.verifiedPackageMetadataRetrieved", "Verified package metadata retrieved."));
    }

    private static string? SanitizeQuery(string? query)
    {
        if (string.IsNullOrWhiteSpace(query)) return null;
        var trimmed = query.Trim();
        if (trimmed.Length is < 2 or > 100) return null;
        if (trimmed.StartsWith('-') || trimmed.StartsWith('/')) return null;
        if (trimmed.Any(c => char.IsControl(c) || c is '"' or '\'' or ';' or '|' or '&' or '<' or '>'))
            return null;
        return trimmed;
    }

    private async Task<WinGetDiscoveryStatus> VerifySourceAsync(string name, CancellationToken ct)
    {
        var (status, sources) = await ListSourcesAsync(ct).ConfigureAwait(false);
        if (status != WinGetDiscoveryStatus.Ok) return status;

        var matches = sources.Where(source => string.Equals(source.Name, name, StringComparison.OrdinalIgnoreCase)).ToArray();
        return matches is [{ IsOfficialTrusted: true }] ? WinGetDiscoveryStatus.Ok : WinGetDiscoveryStatus.SourceUnverified;
    }

    private static string DescribeSourceStatus(WinGetDiscoveryStatus status) => status switch
    {
        WinGetDiscoveryStatus.NotInstalled => RuntimeText.T("wg.windowsPackageManagerWinget", "Windows Package Manager (winget) is not installed."),
        WinGetDiscoveryStatus.AgreementRequired => RuntimeText.T("wg.wingetSourceAgreementsHave", "WinGet source agreements have not been accepted by the user."),
        WinGetDiscoveryStatus.Offline => RuntimeText.T("wg.wingetSourcesCouldNot", "WinGet sources could not be reached."),
        _ => RuntimeText.T("wg.theConfiguredWingetSource", "The configured WinGet source endpoint could not be verified."),
    };

    private static WinGetDiscoveryStatus ClassifyError(int exitCode, string stdout)
    {
        if (exitCode is unchecked((int)0x8A150014) or unchecked((int)0x8A150017))
            return WinGetDiscoveryStatus.PackageNotFound;
        if (exitCode == unchecked((int)0x8A150016))
            return WinGetDiscoveryStatus.Ambiguous;

        if (exitCode is unchecked((int)0x8A150041) or unchecked((int)0x8A150046)
            || stdout.Contains("agreements", StringComparison.OrdinalIgnoreCase)
            || stdout.Contains("terms of transaction", StringComparison.OrdinalIgnoreCase))
            return WinGetDiscoveryStatus.AgreementRequired;

        if (exitCode is unchecked((int)0x80072EE7) or unchecked((int)0x80072EFD) or unchecked((int)0x8A150107)
            || stdout.Contains("no internet", StringComparison.OrdinalIgnoreCase)
            || stdout.Contains("failed when searching source", StringComparison.OrdinalIgnoreCase)
            || stdout.Contains("network", StringComparison.OrdinalIgnoreCase))
            return WinGetDiscoveryStatus.Offline;

        return WinGetDiscoveryStatus.Failed;
    }

    private static string DescribeError(WinGetDiscoveryStatus status, int exitCode) => status switch
    {
        WinGetDiscoveryStatus.Offline => RuntimeText.T("wg.wingetSourceIsUnreachable", "WinGet source is unreachable (offline or network unavailable)."),
        WinGetDiscoveryStatus.AgreementRequired => RuntimeText.T("wg.wingetSourceAgreementsHave", "WinGet source agreements have not been accepted by the user."),
        WinGetDiscoveryStatus.Ambiguous => RuntimeText.T("wg.multiplePackagesMatchedRefine", "Multiple packages matched; refine the exact package identifier."),
        WinGetDiscoveryStatus.PackageNotFound => RuntimeText.T("wg.noMatchingPackageOr", "No matching package or manifest was found."),
        _ => RuntimeText.T("winget.exit", "WinGet exited with code 0x{0}.", exitCode.ToString("X8")),
    };

    internal static List<WinGetVerifiedSource>? ParseSourceTable(string output)
    {
        var lines = NormalizeLines(output);
        var dash = lines.FindIndex(l => l.Length >= 10 && l.All(c => c == '-'));
        if (dash <= 0) return null;

        var header = lines[dash - 1];
        var starts = ColumnStarts(header);
        if (starts.Count < 2 || starts[0] != 0) return null;

        var list = new List<WinGetVerifiedSource>();
        for (var i = dash + 1; i < lines.Count; i++)
        {
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line)) break;
            if (line.Length <= starts[1]) return null;
            var name = Cell(line, starts, 0);
            var arg = Cell(line, starts, 1);
            if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(arg)) return null;
            list.Add(new WinGetVerifiedSource(name, arg, IsOfficialSourceEndpoint(name, arg)));
        }
        return list;
    }

    internal static List<(string Name, string Id, string Version)>? ParseSearchTable(string output, string expectedSource)
    {
        var lines = NormalizeLines(output);
        var dash = lines.FindIndex(l => l.Length >= 10 && l.All(c => c == '-'));
        if (dash < 0) return lines.Count(l => l.Trim().Length > 1) <= 3 ? [] : null;
        if (dash == 0) return null;

        var header = lines[dash - 1];
        var starts = ColumnStarts(header);
        // Columns: Name, Id, Version [, Match] [, Source]
        if (starts.Count is < 3 or > 5 || starts[0] != 0) return null;

        var list = new List<(string Name, string Id, string Version)>();
        for (var i = dash + 1; i < lines.Count && list.Count < MaxSearchResults; i++)
        {
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line)) break;
            var trimmed = line.Trim();
            if (trimmed.StartsWith('<') && trimmed.EndsWith('>')) break;
            if (DisplayWidth(line) <= starts[2]) return null;

            var name = CellByWidth(line, starts, 0);
            var id = CellByWidth(line, starts, 1);
            var version = CellByWidth(line, starts, 2);
            if (!WinGetReader.IsPackageId(id)) return null;

            // If a Source column is present (5th col, or 4th col when no Match column), verify it matches expectedSource.
            if (starts.Count >= 4)
            {
                var lastCol = CellByWidth(line, starts, starts.Count - 1);
                if (OfficialSourcePrefixes.ContainsKey(lastCol)
                    && !lastCol.Equals(expectedSource, StringComparison.OrdinalIgnoreCase))
                    return null;
            }

            list.Add((Clean(name), id, Clean(version)));
        }

        return list;
    }

    internal static WinGetDiscoveredPackage? ParseShowOutput(
        string output,
        string expectedId,
        string sourceName,
        IReadOnlyList<WinGetPackage>? installedSnapshot)
    {
        var lines = NormalizeLines(output);
        string? name = null, version = null, publisher = null, sha256 = null;
        var scope = WinGetInstallScope.Unknown;

        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.StartsWith("Found ", StringComparison.OrdinalIgnoreCase) && line.Contains('['))
            {
                var bracketIdx = line.LastIndexOf('[');
                var endIdx = line.LastIndexOf(']');
                if (bracketIdx > 6 && endIdx > bracketIdx)
                {
                    var foundId = line[(bracketIdx + 1)..endIdx].Trim();
                    if (!foundId.Equals(expectedId, StringComparison.OrdinalIgnoreCase))
                        return null; // Reject mismatched package ID!
                    name = Clean(line[6..bracketIdx].Trim());
                }
                continue;
            }

            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var key = line[..colon].Trim();
            var val = Clean(line[(colon + 1)..].Trim());
            if (string.IsNullOrWhiteSpace(val)) continue;

            if (key.Equals("Version", StringComparison.OrdinalIgnoreCase)) version = val;
            else if (key.Equals("Publisher", StringComparison.OrdinalIgnoreCase)) publisher = val;
            else if (key.Equals("Installer SHA256", StringComparison.OrdinalIgnoreCase) && val.Length == 64 && val.All(Uri.IsHexDigit))
                sha256 = val.ToLowerInvariant();
            else if (key.Equals("Scope", StringComparison.OrdinalIgnoreCase))
            {
                if (val.Equals("user", StringComparison.OrdinalIgnoreCase)) scope = WinGetInstallScope.User;
                else if (val.Equals("machine", StringComparison.OrdinalIgnoreCase)) scope = WinGetInstallScope.Machine;
            }
        }

        if (string.IsNullOrWhiteSpace(version) || string.IsNullOrWhiteSpace(publisher))
            return null;

        var inv = installedSnapshot?.FirstOrDefault(p => p.Id.Equals(expectedId, StringComparison.OrdinalIgnoreCase));
        var state = inv is null
            ? (installedSnapshot is null ? WinGetPackageState.Unknown : WinGetPackageState.NotInstalled)
            : (!string.IsNullOrWhiteSpace(inv.AvailableVersion) ? WinGetPackageState.UpdateAvailable : WinGetPackageState.InstalledCurrent);

        return new WinGetDiscoveredPackage(
            Id: expectedId,
            Name: string.IsNullOrWhiteSpace(name) ? expectedId : name,
            Version: version,
            SourceName: sourceName,
            Publisher: publisher,
            Scope: scope,
            State: state,
            InstalledVersion: inv?.Version,
            AvailableVersion: inv?.AvailableVersion,
            InstallerSha256: sha256,
            SourceVerified: true);
    }

    private static List<string> NormalizeLines(string output) =>
        output.Split('\n').Select(l => l.TrimEnd('\r')).Select(l => l[(l.LastIndexOf('\r') + 1)..]).ToList();

    private static List<int> ColumnStarts(string header)
    {
        var starts = new List<int>();
        for (var i = 0; i < header.Length; i++)
            if (header[i] != ' ' && (i == 0 || header[i - 1] == ' ')) starts.Add(i);
        return starts;
    }

    private static string Cell(string line, List<int> starts, int col)
    {
        if (col >= starts.Count || starts[col] >= line.Length) return "";
        var end = col + 1 < starts.Count ? Math.Min(starts[col + 1], line.Length) : line.Length;
        return line[starts[col]..end].Trim();
    }

    private static string CellByWidth(string line, List<int> starts, int col)
    {
        if (col >= starts.Count) return "";
        var targetStart = starts[col];
        var targetEnd = col + 1 < starts.Count ? starts[col + 1] : int.MaxValue;
        return SliceByDisplayWidth(line, targetStart, targetEnd).Trim();
    }

    internal static string SliceByDisplayWidth(string line, int startCol, int endCol)
    {
        var width = 0;
        var startIdx = -1;
        var endIdx = line.Length;
        for (var i = 0; i < line.Length; i++)
        {
            if (startIdx < 0 && width >= startCol) startIdx = i;
            if (width >= endCol) { endIdx = i; break; }
            width += CharDisplayWidth(line[i]);
        }
        if (startIdx < 0) return "";
        return line[startIdx..endIdx];
    }

    internal static int DisplayWidth(string line)
    {
        var w = 0;
        foreach (var ch in line) w += CharDisplayWidth(ch);
        return w;
    }

    /// <summary>Console display column width matching Windows Console / WinGet table padding (East Asian wide = 2, ASCII/normal = 1).</summary>
    internal static int CharDisplayWidth(char ch) =>
        ch is (>= '\u1100' and <= '\u115F')
            or (>= '\u2E80' and <= '\u303E')
            or (>= '\u3041' and <= '\u33FF')
            or (>= '\u3400' and <= '\u4DBF')
            or (>= '\u4E00' and <= '\uA4CF')
            or (>= '\uAC00' and <= '\uD7A3')
            or (>= '\uF900' and <= '\uFAFF')
            or (>= '\uFE10' and <= '\uFE6F')
            or (>= '\uFF01' and <= '\uFF60')
            or (>= '\uFFE0' and <= '\uFFE6')
            ? 2 : 1;

    private static string Clean(string s) => new(s.Where(c => !char.IsControl(c)).Take(128).ToArray());
}
