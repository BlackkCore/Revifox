using System.Globalization;
using System.Windows;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Quarantine;
using Revifox.App.Screens;
using Revifox.Core;
using Wpf.Ui.Appearance;
using Wpf.Ui.Controls;

namespace Revifox.App.Shell;

/// <summary>Command-line options of the product window: <c>[--fixture=healthy|finding] [--lang=en|fa] [--theme=light|dark] [--mode=simple|advanced] [--screen=home|findings|review|results|timeline|live|changes|settings|startup]</c>.</summary>
public sealed record ShellOptions(FixtureScenario? Fixture, string? Language, ThemeChoice? Theme, UiMode? Mode, string? Screen)
{
    public static ShellOptions Parse(IEnumerable<string> args)
    {
        var map = args.Where(a => a.StartsWith("--", StringComparison.Ordinal) && a.Contains('=')).Select(a => a.Split('=', 2)).ToDictionary(p => p[0].ToLowerInvariant(), p => p[1].ToLowerInvariant());
        return new ShellOptions(
            map.GetValueOrDefault("--fixture") switch { "healthy" => FixtureScenario.Healthy, "finding" => FixtureScenario.OneFinding, _ => null },
            map.GetValueOrDefault("--lang") is "fa" or "en" ? map["--lang"] : null,
            map.GetValueOrDefault("--theme") switch { "light" => ThemeChoice.Light, "dark" => ThemeChoice.Dark, _ => null },
            map.GetValueOrDefault("--mode") switch { "advanced" => UiMode.Advanced, "simple" => UiMode.Simple, _ => null },
            map.GetValueOrDefault("--screen"));
    }
}

/// <summary>Owns the product window: builds it for the chosen language, follows theme and language changes, and rebuilds when the language changes.</summary>
public sealed class ShellHost
{
    private readonly ShellOptions _options;
    private readonly AppSettings _settings;
    private readonly SettingsStore? _store;
    private readonly IAppData _data;
    private readonly IEngineClient? _realEngine;
    private readonly IUserQuarantineService _quarantine;
    private readonly RuntimeMode _runtimeMode;
    private readonly bool _diagnosisOnly;
    private readonly Action<string> _openLink;
    private ShellWindow? _window;
    private bool _applyingTheme;
    private string _builtLanguage = "";

    public ShellHost(
        ShellOptions options,
        string databasePath,
        IAppData? data = null,
        string? userStateDatabasePath = null,
        RuntimeMode? runtimeMode = null,
        bool? diagnosisOnly = null,
        string? settingsPath = null,
        Action<string>? openLink = null)
    {
        _openLink = openLink ?? (url => WebLinks.Open(url));
        _options = options;
        _runtimeMode = runtimeMode ?? AppPaths.DetectRuntimeMode(Environment.ProcessPath);
        _diagnosisOnly = diagnosisOnly ?? AppBuildMode.IsDiagnosisOnly;
        // Fixture runs never read or write the settings file: the command line decides.
        _store = options.Fixture is null ? new SettingsStore(settingsPath ?? SettingsStore.DefaultPath()) : null;
        _settings = _store?.Load() ?? new AppSettings();
        if (options.Language is { } l) _settings.Language = l;
        if (options.Theme is { } t) _settings.Theme = t;
        if (options.Mode is { } m) _settings.Mode = m;
        _data = data ?? (options.Fixture is { } f ? new FixtureAppData(f) : new LiveAppData(databasePath, userStateDatabasePath: userStateDatabasePath));
        if (options.Fixture is null)
        {
            // Private scan-and-diagnose builds never launch or contact the elevated engine even when installed.
            // Spec §11: Portable mode is strictly diagnosis-only (never contacts or launches an elevated engine).
            // H2 + M1: Installed mode NEVER connects passively to an unlaunched or predictable pipe (closing same-user pipe squatting).
            // Explicit user actions (fix preview, apply, undo, revert all, "Try again" on Changes) launch Revifox.Engine.Host.exe
            // via interactive UAC on a fresh unpredictable 128-bit pipe name bound to the launched process PID (supporting standard-user
            // over-the-shoulder UAC). Once connected, GetStatus reuses that authenticated session.
            _realEngine = _diagnosisOnly
                ? new PrivateDiagnosisOnlyEngineClient()
                : _runtimeMode == RuntimeMode.Installed
                    ? new IpcEngineClient(
                        connectPassive: _ => Task.FromException<System.IO.Stream>(new TimeoutException("No engine session has been launched yet.")),
                        connectForPreview: ct => EnginePipe.LaunchAndConnectAsync(
                            Environment.ProcessPath,
                            TimeSpan.FromSeconds(15),
                            ct))
                    : new PortableDiagnosisOnlyEngineClient();
        }
        // Spec §11: Portable mode and private scan-and-diagnose builds block live quarantine moves, restores, and deletes.
        _quarantine = options.Fixture is not null
            ? FixtureUserQuarantineService.Create(withSampleItem: options.Fixture == FixtureScenario.OneFinding)
            : _diagnosisOnly
                ? new PortableDiagnosisOnlyQuarantineService(Resources.Strings.Get("QuarantineDiagnosisOnly"))
                : _runtimeMode == RuntimeMode.Installed
                    ? LocalUserQuarantineService.Create()
                    : new PortableDiagnosisOnlyQuarantineService();
        _settings.PropertyChanged += OnSettingsChanged;
        ApplicationThemeManager.Changed += OnSystemThemeChanged;
    }

    public RuntimeMode RuntimeMode => _runtimeMode;
    public bool DiagnosisOnly => _diagnosisOnly;
    internal IEngineClient? RealEngineClient => _realEngine;
    public IUserQuarantineService QuarantineService => _quarantine;

    public AppServices CreateRuntimeServices() =>
        new(_settings, _data, _realEngine ?? FixtureEngine.Create(withHistory: _options.Fixture == FixtureScenario.OneFinding), _quarantine, _runtimeMode, ConfigFiles(), OptInVerb(), _diagnosisOnly) { OpenLink = _openLink };

    // Only a real installed engine can be switched; private diagnosis-only builds keep apply opt-in disabled.
    private IElevatedHostVerb? OptInVerb() => !_diagnosisOnly && _realEngine is IpcEngineClient && _runtimeMode == RuntimeMode.Installed ? new InstalledApplyOptInVerb(Environment.ProcessPath) : null;

    /// <summary>Fixture launches show the stand-in codec; the real strict codec is wired here in the final merge (until then the live app says "not available").</summary>
    private IConfigFiles ConfigFiles() => _options.Fixture is not null ? new FixtureConfigFiles() : new CodecConfigFiles();

    public ShellWindow? Window => _window;

    public AppSettings Settings => _settings;

    public ShellWindow Start()
    {
        Build();
        return _window!;
    }

    /// <summary>Once per user. Sample-data runs have no settings file to remember the answer in, so they never ask.</summary>
    public bool ShouldShowWelcome => _store is not null && !_settings.WelcomeDismissed;

    /// <summary>Shows the first-launch welcome over the product window. However it is left, it counts as dismissed.</summary>
    public void ShowWelcomeIfNeeded()
    {
        if (!ShouldShowWelcome || _window is null) return;
        var welcome = new WelcomeWindow(_openLink) { Owner = _window };
        welcome.Closed += (_, _) => _settings.WelcomeDismissed = true; // the change handler saves it
        welcome.ShowDialog();
    }

    /// <summary>E7: starts a quiet background update check on startup only when enabled AND a GitHub repository URL is configured.</summary>
    public void StartAutomaticUpdateCheckIfEnabled()
    {
        if (_options.Fixture is not null || !_settings.AutoCheckUpdates) return;
        if (_window?.Model.Screens.OfType<SettingsViewModel>().FirstOrDefault() is not { } settingsVm) return;
        if (!settingsVm.UpdatesConfigured) return;
        _ = settingsVm.CheckForUpdatesAsync();
    }

    private void Build()
    {
        // The UI culture must be set before the window is created: strings are resolved while it loads.
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = _settings.Culture;
        _builtLanguage = _settings.Language;
        DesignTheme.Install(Variant());
        // The stand-in engine's sentences are language-dependent, so it is rebuilt with the window.
        IEngineClient engine = _realEngine ?? FixtureEngine.Create(withHistory: _options.Fixture == FixtureScenario.OneFinding);
        var quarantine = _diagnosisOnly && _options.Fixture is null
            ? new PortableDiagnosisOnlyQuarantineService(Resources.Strings.Get("QuarantineDiagnosisOnly"))
            : _quarantine;
        var services = new AppServices(_settings, _data, engine, quarantine, _runtimeMode, ConfigFiles(), OptInVerb(), _diagnosisOnly) { OpenLink = _openLink };
        var next = new ShellWindow(new ShellViewModel(services, _window?.Model.Current.Key ?? _options.Screen));
        var old = _window;
        _window = next;
        Application.Current.MainWindow = next;
        if (old is not null) SystemThemeWatcher.UnWatch(old);
        next.Show();
        old?.Close();
        // The settings object and the theme manager outlive the window: release everything the retired window and its screens subscribed to.
        old?.Model.Dispose();
        if (_settings.Theme == ThemeChoice.System) SystemThemeWatcher.Watch(next, WindowBackdropType.None);
        // A rebuild only happens because the user picked a language: keyboard focus goes back to that radio button, not to the window.
        if (old is not null)
        {
            FocusAfterChange.Restore(next, "lang-" + _settings.Language);
        }
        // Trim transient startup / rebuild allocations once the UI reaches idle (M8).
        MemoryTrimmer.AfterIdle();
    }

    private ThemeVariant Variant() => _settings.Theme switch
    {
        ThemeChoice.Light => ThemeVariant.Light,
        ThemeChoice.Dark => ThemeVariant.Dark,
        _ => ApplicationThemeManager.GetSystemTheme() is SystemTheme.Dark or SystemTheme.Glow or SystemTheme.CapturedMotion ? ThemeVariant.Dark : ThemeVariant.Light,
    };

    private void OnSettingsChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        switch (e.PropertyName)
        {
            case nameof(AppSettings.Theme):
                _applyingTheme = true;
                try
                {
                    DesignTheme.Apply(Variant());
                    if (_window is not null)
                    {
                        if (_settings.Theme == ThemeChoice.System) SystemThemeWatcher.Watch(_window, WindowBackdropType.None);
                        else SystemThemeWatcher.UnWatch(_window);
                    }
                }
                finally { _applyingTheme = false; }
                break;
            case nameof(AppSettings.Language) when _settings.Language != _builtLanguage:
                // Rebuilding inside the click that caused it would close the window that is handling it: do it on the next dispatcher turn.
                Application.Current.Dispatcher.BeginInvoke(Build);
                break;
        }
        _store?.Save(_settings);
    }

    private void OnSystemThemeChanged(ApplicationTheme theme, System.Windows.Media.Color accent)
    {
        if (_applyingTheme || _settings.Theme != ThemeChoice.System) return;
        _applyingTheme = true;
        try { DesignTheme.Apply(theme == ApplicationTheme.Light ? ThemeVariant.Light : ThemeVariant.Dark); }
        finally { _applyingTheme = false; }
    }
}
