using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Quarantine;
using Revifox.Core;

namespace Revifox.App.Shell;

public enum UiMode { Simple, Advanced }

public enum ThemeChoice { System, Light, Dark }

/// <summary>The user's choices. Plain preferences only: no names, paths or measurements are ever stored here.</summary>
public sealed class AppSettings : Observable
{
    private UiMode _mode;
    private ThemeChoice _theme;
    private string _language = "en";
    private bool _welcomeDismissed;
    private bool _autoCheckUpdates = true;
    private bool _includePrereleases;
    private bool _railCollapsed;
    private UserIntentProfileV1 _optimization = new();

    /// <summary>The first-launch welcome was answered or closed, so it is never shown again.</summary>
    public bool WelcomeDismissed { get => _welcomeDismissed; set => Set(ref _welcomeDismissed, value); }

    public bool RailCollapsed { get => _railCollapsed; set => Set(ref _railCollapsed, value); }

    public UiMode Mode { get => _mode; set => Set(ref _mode, value); }
    public ThemeChoice Theme { get => _theme; set => Set(ref _theme, value); }

    /// <summary>"en" or "fa". Changing it rebuilds the window in the new language.</summary>
    public string Language { get => _language; set => Set(ref _language, value is "fa" ? "fa" : "en"); }

    /// <summary>Automatically check GitHub Releases for newer versions on startup (when a repository URL is configured).</summary>
    public bool AutoCheckUpdates { get => _autoCheckUpdates; set => Set(ref _autoCheckUpdates, value); }

    /// <summary>Opt into Beta and RC pre-release versions (disabled by default; stable releases only).</summary>
    public bool IncludePrereleases { get => _includePrereleases; set => Set(ref _includePrereleases, value); }
    public UserIntentProfileV1 Optimization { get => _optimization; set => Set(ref _optimization, value ?? new()); }

    [JsonIgnore]
    public CultureInfo Culture => CultureInfo.GetCultureInfo(Language == "fa" ? "fa-IR" : "en-US");
}

/// <summary>Loads and saves <see cref="AppSettings"/> as a small JSON file. A missing or unreadable file means defaults; saving never throws into the UI.</summary>
public sealed class SettingsStore(string path)
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

    public static string DefaultPath() =>
        Environment.GetEnvironmentVariable("REVIFOX_SETTINGS") is { Length: > 0 } p ? p
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Revifox", "settings.json");

    public AppSettings Load()
    {
        try
        {
            if (File.Exists(path) && JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path), Options) is { } loaded) return loaded;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { /* defaults */ }
        return new AppSettings();
    }

    public bool Save(AppSettings settings)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
            File.WriteAllText(path, JsonSerializer.Serialize(settings, Options));
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }
}

/// <summary>What every screen needs. <see cref="Navigate"/> is set by the shell.</summary>
/// <summary>One startup item the user ticked on the Startup screen: the title stays on screen; only <see cref="Selection"/> (template id + opaque token) can reach the engine client.</summary>
public sealed record StartupPick(string Title, StartupSelection Selection);

/// <summary>
/// What the user explicitly chose to look at in Review (a profile, ticked startup items, an imported file). Review reads it once and clears it, so nothing is
/// ticked on a later visit or after a Simple/Advanced switch. Only fully reversible entries are pre-ticked, and none when <paramref name="PreTick"/> is false
/// (an imported file): a tick is the user's OK, so anything that cannot be fully undone, or came from a file, must be ticked by hand.
/// </summary>
public sealed record ReviewHandoff(IReadOnlyList<string> EntryIds, IReadOnlyList<StartupPick> Startup, bool PreTick = true);

public static class AppBuildMode
{
#if PRIVATE_DIAGNOSIS_ONLY
    public const bool IsDiagnosisOnly = true;
#else
    public const bool IsDiagnosisOnly = false;
#endif
}

public interface IAppUpdateService
{
    bool IsConfigured { get; }
    string CurrentVersion { get; }
    Task<Revifox.Updater.GitHubUpdateCheckResult> CheckForUpdatesAsync(bool includePrereleases, CancellationToken ct);
    Task<Revifox.Updater.GitHubDownloadVerifyResult> DownloadAndVerifyAsync(Revifox.Updater.AvailableReleaseInfo release, CancellationToken ct);
    bool LaunchVerifiedInstaller(string verifiedMsiPath, string expectedSha256);
}

public sealed class LiveGitHubAppUpdateService : IAppUpdateService
{
    private readonly string _repositoryUrl;
    private readonly string _currentVersion;
    private Revifox.Updater.HttpGitHubReleaseTransport? _transport;
    private Revifox.Updater.NativeBundleUpdater? _updater;

    // The informational version keeps the pre-release label the numeric assembly version drops.
    internal static string BuildVersion() => typeof(LiveGitHubAppUpdateService).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
        .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().First().InformationalVersion.Split('+')[0];

    public LiveGitHubAppUpdateService(string? repositoryUrl = null, string? currentVersion = null)
    {
        _repositoryUrl = (repositoryUrl ?? Branding.GitHubRepositoryUrl).Trim();
        _currentVersion = string.IsNullOrWhiteSpace(currentVersion) ? BuildVersion() : currentVersion;
    }

    public bool IsConfigured => _repositoryUrl.StartsWith("https://github.com/", StringComparison.OrdinalIgnoreCase);
    public string CurrentVersion => _currentVersion;

    // Lazy initialization keeps System.Net.Http / SocketsHttpHandler and background timer threads unloaded at startup.
    // GitHub is discovery and transport only: the elevated, installed verifier authenticates the downloaded signed bundle. No Authenticode or MSI step exists on this path.
    private Revifox.Updater.NativeBundleUpdater EnsureUpdater()
    {
        if (_updater is not null) return _updater;
        _transport = new Revifox.Updater.HttpGitHubReleaseTransport(userAgentVersion: _currentVersion);
        _updater = new Revifox.Updater.NativeBundleUpdater(_repositoryUrl, _currentVersion, _transport);
        return _updater;
    }

    public Task<Revifox.Updater.GitHubUpdateCheckResult> CheckForUpdatesAsync(bool includePrereleases, CancellationToken ct) =>
        !IsConfigured
            ? Task.FromResult(new Revifox.Updater.GitHubUpdateCheckResult(Revifox.Updater.GitHubUpdateCheckStatus.NotConfigured, "Update repository is not configured yet."))
            : EnsureUpdater().CheckForUpdatesAsync(includePrereleases, ct);

    public Task<Revifox.Updater.GitHubDownloadVerifyResult> DownloadAndVerifyAsync(Revifox.Updater.AvailableReleaseInfo release, CancellationToken ct) =>
        EnsureUpdater().DownloadAsync(release, ct);

    public bool LaunchVerifiedInstaller(string verifiedMsiPath, string expectedSha256) =>
        EnsureUpdater().Launch(verifiedMsiPath);
}

/// <summary>The scan-only edition has no engine, no helper and no elevation path, so it also has no update path: no transport, no download and no installer.</summary>
public sealed class DiagnosisOnlyAppUpdateService : IAppUpdateService
{
    private const string Reason = "Updates are not available in the scan-only edition.";
    public bool IsConfigured => false;
    public string CurrentVersion { get; } = LiveGitHubAppUpdateService.BuildVersion();
    public Task<Revifox.Updater.GitHubUpdateCheckResult> CheckForUpdatesAsync(bool includePrereleases, CancellationToken ct) =>
        Task.FromResult(new Revifox.Updater.GitHubUpdateCheckResult(Revifox.Updater.GitHubUpdateCheckStatus.NotConfigured, Reason));
    public Task<Revifox.Updater.GitHubDownloadVerifyResult> DownloadAndVerifyAsync(Revifox.Updater.AvailableReleaseInfo release, CancellationToken ct) =>
        Task.FromResult(new Revifox.Updater.GitHubDownloadVerifyResult(Revifox.Updater.GitHubDownloadVerifyStatus.RejectedNotConfigured, Reason));
    public bool LaunchVerifiedInstaller(string verifiedMsiPath, string expectedSha256) => false;
}

/// <summary>Sample-data runs: no transport, no download and no installer, whoever asks.</summary>
public sealed class FixtureAppUpdateService : IAppUpdateService
{
    private const string Reason = "Updates are off with example data.";
    public bool IsConfigured => false;
    public string CurrentVersion { get; } = LiveGitHubAppUpdateService.BuildVersion();
    public Task<Revifox.Updater.GitHubUpdateCheckResult> CheckForUpdatesAsync(bool includePrereleases, CancellationToken ct) =>
        Task.FromResult(new Revifox.Updater.GitHubUpdateCheckResult(Revifox.Updater.GitHubUpdateCheckStatus.NotConfigured, Reason));
    public Task<Revifox.Updater.GitHubDownloadVerifyResult> DownloadAndVerifyAsync(Revifox.Updater.AvailableReleaseInfo release, CancellationToken ct) =>
        Task.FromResult(new Revifox.Updater.GitHubDownloadVerifyResult(Revifox.Updater.GitHubDownloadVerifyStatus.RejectedNotConfigured, Reason));
    public bool LaunchVerifiedInstaller(string verifiedMsiPath, string expectedSha256) => false;
}

public sealed class AppServices(AppSettings settings, IAppData data, IEngineClient engine, IUserQuarantineService? quarantine = null, RuntimeMode runtimeMode = RuntimeMode.Portable, IConfigFiles? configFiles = null, IElevatedHostVerb? optInVerb = null, bool diagnosisOnly = false, IAppUpdateService? updates = null)
{
    /// <summary>True when built as a private scan-and-diagnose-only package: never launches the elevated engine, applies changes, or quarantines files.</summary>
    public bool DiagnosisOnly { get; } = diagnosisOnly;
    /// <summary>Runs the elevated "allow changes" verb of the installed engine host; null when it cannot exist here (portable, fixtures, diagnosis-only builds).</summary>
    public IElevatedHostVerb? OptInVerb { get; } = optInVerb;
    /// <summary>GitHub Releases update service for <see cref="Branding.GitHubRepositoryUrl"/>.</summary>
    public IAppUpdateService Updates { get; } = diagnosisOnly && updates is not FixtureAppUpdateService ? new DiagnosisOnlyAppUpdateService() : updates ?? new LiveGitHubAppUpdateService();
    /// <summary>
    /// Turning off the installed opt-in invalidates open confirmations in this shell. The engine independently checks its flag on every request.
    /// </summary>
    /// <summary>Closes the app once the updater is running: it cannot replace files this app and its engine hold.</summary>
    public Action CloseForUpdate { get; init; } = static () => System.Windows.Application.Current?.MainWindow?.Close();
    public bool ApplySuppressed { get; private set; }
    public event Action? ApplyRevoked;

    public void SetApplySuppressed(bool suppressed)
    {
        ApplySuppressed = suppressed;
        if (suppressed) ApplyRevoked?.Invoke();
    }
    public AppSettings Settings { get; } = settings;
    public IAppData Data { get; } = data;
    public IEngineClient Engine { get; } = engine;
    public IUserQuarantineService Quarantine { get; } = quarantine ?? FixtureUserQuarantineService.Empty();
    public RuntimeMode RuntimeMode { get; } = runtimeMode;

    /// <summary>The portable copy's own sentence, from what it can actually reach: scan-only, a different installed version, or the installed helper. Null for an installed copy.</summary>
    public string? PortableNoteKey => DiagnosisOnly ? null
        : Engine is PortableDiagnosisOnlyEngineClient { VersionMismatch: true } ? "ReviewPortableMismatchNote"
        : Engine is PortableDiagnosisOnlyEngineClient ? "ReviewPortableNote"
        : RuntimeMode == RuntimeMode.Portable && Engine is IpcEngineClient ? "ReviewPortableHelperNote"
        : null;
    public IConfigFiles ConfigFiles { get; } = configFiles ?? new UnavailableConfigFiles();
    public ReviewHandoff? PendingReview { get; set; }
    /// <summary>A page asking the Library to open on one category.</summary>
    public string? PendingLibraryCategory { get; set; }
    public Action<string> Navigate { get; set; } = _ => { };

    /// <summary>A run the user asked to undo on another page; History previews it when it opens.</summary>
    public string? PendingRunUndo { get; set; }
    /// <summary>Opens a web address in the default browser; only an explicit click calls it.</summary>
    public Action<string> OpenLink { get; set; } = url => WebLinks.Open(url);
}
