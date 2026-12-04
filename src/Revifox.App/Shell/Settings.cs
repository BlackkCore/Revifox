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

    /// <summary>The first-launch welcome was answered or closed, so it is never shown again.</summary>
    public bool WelcomeDismissed { get => _welcomeDismissed; set => Set(ref _welcomeDismissed, value); }

    public UiMode Mode { get => _mode; set => Set(ref _mode, value); }
    public ThemeChoice Theme { get => _theme; set => Set(ref _theme, value); }

    /// <summary>"en" or "fa". Changing it rebuilds the window in the new language.</summary>
    public string Language { get => _language; set => Set(ref _language, value is "fa" ? "fa" : "en"); }

    /// <summary>E7: automatically check GitHub Releases for newer versions on startup (when a repository URL is configured).</summary>
    public bool AutoCheckUpdates { get => _autoCheckUpdates; set => Set(ref _autoCheckUpdates, value); }

    /// <summary>E7: opt into Beta and RC pre-release versions (disabled by default; stable releases only).</summary>
    public bool IncludePrereleases { get => _includePrereleases; set => Set(ref _includePrereleases, value); }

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
    private Revifox.Updater.GitHubReleaseUpdater? _updater;

    public LiveGitHubAppUpdateService(string? repositoryUrl = null, string? currentVersion = null)
    {
        _repositoryUrl = (repositoryUrl ?? Branding.GitHubRepositoryUrl).Trim();
        _currentVersion = string.IsNullOrWhiteSpace(currentVersion)
            // The informational version keeps the pre-release label the numeric assembly version drops.
            ? typeof(LiveGitHubAppUpdateService).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
                .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().First().InformationalVersion.Split('+')[0]
            : currentVersion;
    }

    public bool IsConfigured => _repositoryUrl.StartsWith("https://github.com/", StringComparison.OrdinalIgnoreCase);
    public string CurrentVersion => _currentVersion;

    // Lazy initialization keeps System.Net.Http / SocketsHttpHandler and background timer threads unloaded at startup (M8).
    private Revifox.Updater.GitHubReleaseUpdater EnsureUpdater()
    {
        if (_updater is not null) return _updater;
        _transport = new Revifox.Updater.HttpGitHubReleaseTransport(userAgentVersion: _currentVersion);
        _updater = new Revifox.Updater.GitHubReleaseUpdater(
            _repositoryUrl,
            _currentVersion,
            _transport,
            new Revifox.Updater.PinnedAuthenticodeVerifier(Branding.ProductionPublisherThumbprints));
        return _updater;
    }

    public Task<Revifox.Updater.GitHubUpdateCheckResult> CheckForUpdatesAsync(bool includePrereleases, CancellationToken ct) =>
        !IsConfigured
            ? Task.FromResult(new Revifox.Updater.GitHubUpdateCheckResult(Revifox.Updater.GitHubUpdateCheckStatus.NotConfigured, "Update repository is not configured yet."))
            : EnsureUpdater().CheckForUpdatesAsync(includePrereleases, ct);

    public Task<Revifox.Updater.GitHubDownloadVerifyResult> DownloadAndVerifyAsync(Revifox.Updater.AvailableReleaseInfo release, CancellationToken ct) =>
        EnsureUpdater().DownloadAndVerifyAsync(release, ct);

    public bool LaunchVerifiedInstaller(string verifiedMsiPath, string expectedSha256) =>
        EnsureUpdater().LaunchVerifiedInstaller(verifiedMsiPath, expectedSha256);
}

public sealed class AppServices(AppSettings settings, IAppData data, IEngineClient engine, IUserQuarantineService? quarantine = null, RuntimeMode runtimeMode = RuntimeMode.Portable, IConfigFiles? configFiles = null, IElevatedHostVerb? optInVerb = null, bool diagnosisOnly = false, IAppUpdateService? updates = null)
{
    /// <summary>True when built as a private scan-and-diagnose-only package: never launches the elevated engine, applies changes, or quarantines files.</summary>
    public bool DiagnosisOnly { get; } = diagnosisOnly;
    /// <summary>Runs the elevated "allow changes" verb of the installed engine host; null when it cannot exist here (portable, fixtures, diagnosis-only builds).</summary>
    public IElevatedHostVerb? OptInVerb { get; } = optInVerb;
    /// <summary>E7 GitHub Releases update service for <see cref="Branding.GitHubRepositoryUrl"/>.</summary>
    public IAppUpdateService Updates { get; } = updates ?? new LiveGitHubAppUpdateService();
    /// <summary>
    /// Turning off the installed opt-in invalidates open confirmations in this shell. The engine independently checks its flag on every request.
    /// </summary>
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
    public IConfigFiles ConfigFiles { get; } = configFiles ?? new UnavailableConfigFiles();
    public ReviewHandoff? PendingReview { get; set; }
    public Action<string> Navigate { get; set; } = _ => { };
    /// <summary>Opens a web address in the default browser; only an explicit click calls it.</summary>
    public Action<string> OpenLink { get; set; } = url => WebLinks.Open(url);
}
