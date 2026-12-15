using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using Revifox.App.Data;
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
public sealed class AppServices(AppSettings settings, IAppData data)
{
    public AppSettings Settings { get; } = settings;
    public IAppData Data { get; } = data;
    public Action<string> Navigate { get; set; } = _ => { };
    /// <summary>Opens a web address in the default browser; only an explicit click calls it.</summary>
    public Action<string> OpenLink { get; set; } = url => WebLinks.Open(url);

    private Revifox.App.V1.RevifoxRuntime? _v1;

    /// <summary>The in-process runtime: the live elevated Windows engine, or the safe simulation for fixture launches.</summary>
    public Revifox.App.V1.RevifoxRuntime V1
    {
        get => _v1 ??= Data.Source == DataSource.Fixture
            ? Revifox.App.V1.RevifoxRuntime.CreateSimulated()
            : Revifox.App.V1.RevifoxRuntime.CreateLive();
        init => _v1 = value;
    }
}
