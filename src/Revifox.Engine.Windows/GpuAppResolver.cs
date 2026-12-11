using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Windows.Security;

namespace Revifox.Engine.Windows;

/// <summary>An application Revifox may set a GPU preference for: the executable Windows has registered and the publisher that must have signed it.</summary>
public sealed record GpuApp(string Id, string ExecutableName, string Publisher);

public sealed record ExecutableIdentity(string Publisher, string Sha256);

public sealed class AmbiguousGpuTargetException() : InvalidOperationException("More than one stored GPU preference matches this recorded application, so its exact path cannot be proven; nothing was changed.");

/// <summary>
/// path binding. Neither the caller nor the catalog ever supplies a path: the engine owns the application table, reads the path from the
/// machine-wide App Paths key (administrators only) and checks the signature. The bound target id carries a hash of that path, so Undo finds the
/// value Revifox wrote by that hash even after the game was updated, moved or uninstalled.
/// </summary>
public sealed class GpuAppResolver(
    IReadOnlyList<GpuApp>? apps = null,
    Func<string, string?>? registeredPath = null,
    Func<string, ExecutableIdentity?>? identify = null,
    Func<IReadOnlyList<string>>? preferenceNames = null,
    Func<string, SelectedExecutable?>? openSelected = null)
{
    // shortcut: no application has real-hardware validation, so none is admitted; add a row together with its signed catalog entry.
    public static IReadOnlyList<GpuApp> Admitted { get; } = [];

    private readonly IReadOnlyList<GpuApp> _apps = apps ?? Admitted;
    private readonly Func<string, string?> _registeredPath = registeredPath ?? ReadAppPath;
    private readonly Func<string, ExecutableIdentity?> _identify = identify ?? ReadIdentity;
    private readonly Func<IReadOnlyList<string>> _preferenceNames = preferenceNames ?? ReadPreferenceNames;
    private readonly Func<string, SelectedExecutable?> _openSelected = openSelected ?? SelectedGameExecutableOpener.Open;
    private readonly Dictionary<string, SelectedExecutable> _selected = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _recorded = new(StringComparer.Ordinal);

    /// <summary>The exact value name the journal authenticated for this id; ignored unless it is the name the id was bound from.</summary>
    public void Recall(string boundId, string name)
    {
        if (TemplateTargets.IsBoundGpuTarget(boundId) && name.Length > 0 && Hash(name) == boundId[^12..]) _recorded[boundId] = name;
    }

    /// <summary>
    /// A user-chosen game: opens the file (see <see cref="SelectedGameExecutableOpener"/>), keeps it open until <see cref="ReleaseSelections"/> and returns the bound id.
    /// The id carries only a hash of the path; the engine, never the caller, decides what it stands for.
    /// </summary>
    public SelectedGame? BindSelected(string requestedPath)
    {
        if (_openSelected(requestedPath) is not { } opened) return null;
        var id = $"gpu-{TemplateTargets.SelectedGameApp}-{Hash(opened.Path)}";
        if (!TemplateTargets.IsSelectedGameTarget(id)) { opened.Held.Dispose(); return null; }
        if (_selected.Remove(id, out var previous)) previous.Held.Dispose();
        _selected[id] = opened;
        var signer = opened.Identity.Publisher.Length == 0 ? "unsigned" : "signer:" + opened.Identity.Publisher;
        return new SelectedGame(id, $"exe:{opened.Identity.Sha256}|{signer}");
    }

    /// <summary>Releases every file <see cref="BindSelected"/> kept open: the end of one request.</summary>
    public void ReleaseSelections()
    {
        foreach (var s in _selected.Values) s.Held.Dispose();
        _selected.Clear();
    }

    /// <summary>The bound id for a table application whose executable passes every check now; null otherwise.</summary>
    public string? Bind(string appId)
    {
        if (TemplateTargets.IsSelectedGameTarget(appId)) return _selected.ContainsKey(appId) ? appId : null;
        var app = _apps.FirstOrDefault(a => a.Id == appId);
        if (app is null || Registered(app) is not { } path || Identity(app, path) is null) return null;
        var bound = $"gpu-{app.Id}-{Hash(path)}";
        return TemplateTargets.IsBoundGpuTarget(bound) ? bound : null;
    }

    /// <summary>For a forward change: the executable a bound id names, only while it is still registered there and still passes the checks.</summary>
    public (string Path, ExecutableIdentity Identity)? Verify(string boundId) =>
        _selected.TryGetValue(boundId, out var chosen) ? (chosen.Path, chosen.Identity) :
        App(boundId) is { } app && Registered(app) is { } path && Hash(path) == boundId[^12..] && Identity(app, path) is { } identity
            ? (path, identity) : null;

    /// <summary>For reading and Undo, with no identity checks: the preference value name a bound id stands for, or null when there is none.</summary>
    /// <exception cref="AmbiguousGpuTargetException">more than one stored value name carries this id's hash, so the original path cannot be proven.</exception>
    public string? PathOf(string boundId)
    {
        if (!TemplateTargets.IsBoundGpuTarget(boundId)) return null;
        var hash = boundId[^12..];
        if (_selected.TryGetValue(boundId, out var chosen)) return chosen.Path;
        if (_recorded.TryGetValue(boundId, out var recorded)) return recorded;
        // the first digest match is not proof of the original path. A second match fails closed instead of picking one.
        var matches = _preferenceNames().Where(name => Hash(name) == hash).Take(2).ToList();
        if (matches.Count > 1) throw new AmbiguousGpuTargetException();
        return matches.Count == 1 ? matches[0]
            : App(boundId) is { } app && Registered(app) is { } path && Hash(path) == hash ? path : null;
    }

    private GpuApp? App(string boundId) =>
        TemplateTargets.IsBoundGpuTarget(boundId) ? _apps.FirstOrDefault(a => a.Id == boundId[4..^13]) : null;

    /// <summary>The registered path, only when it is a plain local drive path to the expected file outside the Windows folder.</summary>
    private string? Registered(GpuApp app)
    {
        var path = _registeredPath(app.ExecutableName)?.Trim().Trim('"');
        if (path is not { Length: > 3 } || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\' || path.IndexOf(':', 2) >= 0) return null;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        return string.Equals(Path.GetFullPath(path), path, StringComparison.Ordinal)
            && string.Equals(Path.GetFileName(path), app.ExecutableName, StringComparison.OrdinalIgnoreCase)
            && !path.StartsWith(windows, StringComparison.OrdinalIgnoreCase)
            && !SecurityDenyList.IsProtected(app.ExecutableName)
            ? path : null;
    }

    private ExecutableIdentity? Identity(GpuApp app, string path) =>
        _identify(path) is { } identity && string.Equals(identity.Publisher, app.Publisher, StringComparison.Ordinal) ? identity : null;

    private static string Hash(string path) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(path.ToUpperInvariant())))[..12];

    private static ExecutableIdentity? ReadIdentity(string path)
    {
        try
        {
            if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(path).IsCompliant || new DriveInfo(path[..3]).DriveType != DriveType.Fixed) return null;
            // Held open without write or delete sharing, so the bytes hashed are the bytes whose signature is checked.
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (WinVerifyTrustSignatureVerifier.RunWinVerifyTrust(path) != 0) return null;
            using var signer = WinVerifyTrustSignatureVerifier.TryExtractSignerCertificate(path);
            return signer is null ? null
                : new(signer.GetNameInfo(X509NameType.SimpleName, forIssuer: false), Convert.ToHexString(SHA256.HashData(file)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException) { return null; }
    }

    private static string? ReadAppPath(string executableName)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var key = machine.OpenSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{executableName}");
                if (key?.GetValue(null) is string path) return path;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException) { return null; }
        }
        return null;
    }

    private static IReadOnlyList<string> ReadPreferenceNames()
    {
        // An unreadable key must not look like "no value": the store's own read then fails closed.
        using var key = Registry.CurrentUser.OpenSubKey(WindowsPerAppGpuPreferenceStore.DirectXSubKey);
        return key?.GetValueNames() ?? [];
    }
}
