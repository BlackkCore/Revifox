using System.Text.Json;

namespace Revifox.WinGet;

public enum WinGetReadStatus { Ok, NotInstalled, Failed }

/// <param name="Name">The export has no display names, so this is the package id unless the upgrade table gave a name.</param>
public sealed record WinGetPackage(string Id, string Name, string Version, string? AvailableVersion);

public sealed record WinGetInventory(IReadOnlyList<WinGetPackage> Apps, WinGetReadStatus Status)
{
    public static WinGetInventory Of(WinGetReadStatus status) => new([], status);
}

/// <param name="Launched">False when winget.exe could not be started at all (not installed).</param>
public sealed record WinGetProcessResult(bool Launched, int ExitCode, string StdOut, bool TimedOut);

/// <summary>The only way the reader touches a process; tests fake it. Implementations never elevate, never use a shell and never pass the arguments through one.</summary>
public interface IWinGetProcessRunner
{
    Task<WinGetProcessResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct);
}

/// <summary>
/// READ-ONLY inventory of installed apps and available updates. Approach: installed apps come from machine-readable <c>winget export -o &lt;temp file&gt;</c> JSON (fixed argument list, no user
/// input); available updates come from <c>winget upgrade</c> text, parsed defensively by column positions taken from the header line (no localized word is ever matched). Any surprise
/// (missing header, unexpected column count, misaligned row, id outside the charset, bad JSON, timeout, non-zero exit) gives <see cref="WinGetReadStatus.Failed"/>, never a guess.
/// Never installs, upgrades or uninstalls, never accepts source or package agreements, and never runs elevated.
/// </summary>
public sealed class WinGetReader(IWinGetProcessRunner runner, TimeSpan? timeout = null)
{
    public const int MaxExportBytes = 8 * 1024 * 1024, MaxPackages = 5000;
    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromSeconds(60);

    public async Task<WinGetInventory> ReadAsync(CancellationToken ct = default)
    {
        var exportPath = Path.Combine(Path.GetTempPath(), "revifox-winget-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            // --disable-interactivity: never wait for input. No --accept-*-agreements: accepting terms is not ours to do.
            var export = await runner.RunAsync(["export", "-o", exportPath, "--include-versions", "--disable-interactivity"], _timeout, ct).ConfigureAwait(false);
            if (!export.Launched) return WinGetInventory.Of(WinGetReadStatus.NotInstalled);
            if (export.TimedOut || export.ExitCode != 0) return WinGetInventory.Of(WinGetReadStatus.Failed);
            var installed = ParseExport(exportPath);
            if (installed is null) return WinGetInventory.Of(WinGetReadStatus.Failed);

            var upgrade = await runner.RunAsync(["upgrade", "--disable-interactivity"], _timeout, ct).ConfigureAwait(false);
            if (!upgrade.Launched) return WinGetInventory.Of(WinGetReadStatus.NotInstalled);
            if (upgrade.TimedOut || upgrade.ExitCode != 0) return WinGetInventory.Of(WinGetReadStatus.Failed);
            var updates = ParseUpgradeTable(upgrade.StdOut);
            if (updates is null) return WinGetInventory.Of(WinGetReadStatus.Failed);

            var apps = installed.ToDictionary(p => p.Id, StringComparer.OrdinalIgnoreCase);
            foreach (var u in updates)
                apps[u.Id] = apps.TryGetValue(u.Id, out var have) ? have with { Name = u.Name, AvailableVersion = u.AvailableVersion } : u;
            return new WinGetInventory([.. apps.Values.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)], WinGetReadStatus.Ok);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            return WinGetInventory.Of(WinGetReadStatus.Failed);
        }
        finally
        {
            try { File.Delete(exportPath); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* a temp file left behind is harmless */ }
        }
    }

    /// <summary>The packages of a <c>winget export</c> file ({"Sources":[{"Packages":[{"PackageIdentifier","Version"}]}]}), or null when the file is missing, too big or not that shape.</summary>
    internal static List<WinGetPackage>? ParseExport(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists || info.Length > MaxExportBytes) return null;
        using var doc = JsonDocument.Parse(File.ReadAllBytes(path), new JsonDocumentOptions { MaxDepth = 16 });
        if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("Sources", out var sources) || sources.ValueKind != JsonValueKind.Array) return null;
        var list = new List<WinGetPackage>();
        foreach (var source in sources.EnumerateArray())
        {
            if (source.ValueKind != JsonValueKind.Object || !source.TryGetProperty("Packages", out var packages) || packages.ValueKind != JsonValueKind.Array) return null;
            foreach (var p in packages.EnumerateArray())
            {
                if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty("PackageIdentifier", out var idElement) || idElement.ValueKind != JsonValueKind.String) return null;
                var id = idElement.GetString();
                if (!IsPackageId(id) || list.Count >= MaxPackages) return null;
                var version = p.TryGetProperty("Version", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
                list.Add(new WinGetPackage(id!, id!, Clean(version), null));
            }
        }
        return list;
    }

    internal static bool IsPackageId(string? s) => Revifox.Core.ConfigDocumentCodec.IsWinGetId(s);

    private static string Clean(string s) => new(s.Where(c => !char.IsControl(c)).Take(64).ToArray());

    /// <summary>
    /// Parses the table of <c>winget upgrade</c>: the header is the line right above a run of 10 or more dashes; column starts are the header's word starts and must number 4 or 5
    /// (Name, Id, Version, Available[, Source]). Rows end at the first blank line or the footer sentence that starts with the row count. A row with column gaps whose cells do not line up,
    /// or whose id is outside the charset, makes the whole parse fail. Returns null on any mismatch; an empty list when winget says nothing is upgradable.
    /// </summary>
    internal static List<WinGetPackage>? ParseUpgradeTable(string output)
    {
        var lines = output.Split('\n').Select(l => l.TrimEnd('\r')).Select(l => l[(l.LastIndexOf('\r') + 1)..]).ToList();
        var dash = lines.FindIndex(l => l.Length >= 10 && l.All(c => c == '-'));
        // Note: no table and at most 3 real lines is read as winget's localized "nothing to upgrade" message; anything longer without a header is a mismatch.
        if (dash < 0) return lines.Count(l => l.Trim().Length > 1) <= 3 ? [] : null;
        if (dash == 0) return null;

        var header = lines[dash - 1];
        var starts = new List<int>();
        for (var i = 0; i < header.Length; i++)
            if (header[i] != ' ' && (i == 0 || header[i - 1] == ' ')) starts.Add(i);
        if (starts.Count is < 4 or > 5 || starts[0] != 0) return null;

        var result = new List<WinGetPackage>();
        for (var i = dash + 1; i < lines.Count; i++)
        {
            var line = lines[i];
            if (line.Trim().Length == 0) break;
            // The footer is a localized sentence that starts with the row count ("2 upgrades available."). Any other line that does not line up is a mismatch (Failed), never silently dropped rows.
            if (int.TryParse(line.AsSpan().TrimStart().ToString().Split(' ')[0], out var n) && n == result.Count && !line.Contains("  ")) break;
            if (WinGetDiscoveryClient.DisplayWidth(line) <= starts[3]) return null;
            if (starts.Skip(1).Any(s =>
            {
                var before = WinGetDiscoveryClient.SliceByDisplayWidth(line, s - 1, s);
                return before.Length > 0 && before != " ";
            })) return null;
            string Cell(int c) => WinGetDiscoveryClient.SliceByDisplayWidth(line, starts[c], c + 1 < starts.Count ? starts[c + 1] : int.MaxValue).Trim();
            var id = Cell(1);
            if (!IsPackageId(id) || result.Count >= MaxPackages) return null;
            var available = Cell(3);
            if (available.Length == 0) return null;
            result.Add(new WinGetPackage(id, Clean(Cell(0)), Clean(Cell(2)), Clean(available)));
        }
        return result;
    }
}
