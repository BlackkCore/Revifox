using System.Globalization;
using System.Windows;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Screens;
using Revifox.Core;
using Wpf.Ui.Appearance;
using Wpf.Ui.Controls;

namespace Revifox.App.Shell;

/// <summary>Command-line options of the product window: <c>[--fixture=healthy|finding|new|partial|nocatalog] [--lang=en|fa] [--theme=light|dark] [--mode=simple|advanced] [--screen=home|library|apps|gaming|diagnostics|history|settings, or a page key such as findings or changes]</c>.</summary>
public sealed record ShellOptions(FixtureScenario? Fixture, string? Language, ThemeChoice? Theme, UiMode? Mode, string? Screen)
{
    public static ShellOptions Parse(IEnumerable<string> args)
    {
        var map = args.Where(a => a.StartsWith("--", StringComparison.Ordinal) && a.Contains('=')).Select(a => a.Split('=', 2)).ToDictionary(p => p[0].ToLowerInvariant(), p => p[1].ToLowerInvariant());
        return new ShellOptions(
            map.GetValueOrDefault("--fixture") switch
            {
                "healthy" => FixtureScenario.Healthy, "finding" => FixtureScenario.OneFinding, "new" => FixtureScenario.NotScanned,
                "partial" => FixtureScenario.Partial, "nocatalog" => FixtureScenario.NoCatalog, _ => null,
            },
            map.GetValueOrDefault("--lang") is "fa" or "en" ? map["--lang"] : null,
            map.GetValueOrDefault("--theme") switch { "light" => ThemeChoice.Light, "dark" => ThemeChoice.Dark, _ => null },
            map.GetValueOrDefault("--mode") switch { "advanced" => UiMode.Advanced, "simple" => UiMode.Simple, _ => null },
            map.GetValueOrDefault("--screen"));
    }
}

/// <summary>Owns the product window: builds it for the chosen language, follows theme and language changes, and rebuilds when the language changes.</summary>
public sealed class ShellHost : IDisposable
{
    private readonly ShellOptions _options;
    private readonly AppSettings _settings;
    private readonly SettingsStore? _store;
    private readonly IAppData _data;
    private readonly Action<string> _openLink;
    private readonly Revifox.App.V1.RevifoxRuntime _v1Runtime;
    private ShellWindow? _window;
    private bool _applyingTheme;
    private string _builtLanguage = "";

    public ShellHost(ShellOptions options, IAppData? data = null, string? settingsPath = null, Action<string>? openLink = null)
    {
        // Example-data runs open no browser and contact no update server.
        _openLink = openLink ?? (options.Fixture is null ? url => WebLinks.Open(url) : BlockedLink);
        _options = options;
        // Fixture runs never read or write the settings file: the command line decides.
        _store = options.Fixture is null ? new SettingsStore(settingsPath ?? SettingsStore.DefaultPath()) : null;
        _settings = _store?.Load() ?? new AppSettings();
        if (options.Language is { } l) _settings.Language = l;
        if (options.Theme is { } t) _settings.Theme = t;
        if (options.Mode is { } m) _settings.Mode = m;
        _data = data ?? (options.Fixture is { } f ? new FixtureAppData(f) : new LiveAppData());
        // Set before the runtime exists: opening the Undo history can already produce a message (an untrusted folder kept aside).
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.DefaultThreadCurrentUICulture = _settings.Culture;
        Revifox.Core.RuntimeText.Resolver ??= Resources.Strings.TryGetRuntime;
        _v1Runtime = options.Fixture is not null
            ? Revifox.App.V1.RevifoxRuntime.CreateSimulated()
            : Revifox.App.V1.RevifoxRuntime.CreateLive();
        _settings.PropertyChanged += OnSettingsChanged;
        ApplicationThemeManager.Changed += OnSystemThemeChanged;
    }

    internal static void BlockedLink(string url) { }
    public AppServices CreateRuntimeServices() => new(_settings, _data) { OpenLink = _openLink, V1 = _v1Runtime };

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

    /// <summary>Starts a quiet background update check on startup only when enabled AND a GitHub repository URL is configured.</summary>
    public void StartAutomaticUpdateCheckIfEnabled()
    {
        if (_options.Fixture is not null || !_settings.AutoCheckUpdates) return;
        if (_window?.Model.Screens.OfType<SettingsViewModel>().FirstOrDefault() is not { } settingsVm) return;
        _ = settingsVm.CheckPortableUpdateAsync();
    }

    public void Dispose()
    {
        _settings.PropertyChanged -= OnSettingsChanged;
        ApplicationThemeManager.Changed -= OnSystemThemeChanged;
        if (_window is not null)
        {
            try
            {
                if (System.Windows.PresentationSource.FromVisual(_window) is not null)
                    SystemThemeWatcher.UnWatch(_window);
            }
            catch { }
        }
        _v1Runtime.Dispose();
    }

    private void Build()
    {
        // The UI culture must be set before the window is created: strings are resolved while it loads.
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = _settings.Culture;
        // Engine messages are produced on pool threads: they follow the default culture and the shared resolver.
        CultureInfo.DefaultThreadCurrentUICulture = _settings.Culture;
        Revifox.Core.RuntimeText.Resolver ??= Resources.Strings.TryGetRuntime;
        _builtLanguage = _settings.Language;
        DesignTheme.Install(Variant());
        var services = CreateRuntimeServices();
        var next = new ShellWindow(new ShellViewModel(services, _window?.Model.CurrentKey ?? _options.Screen));
        var old = _window;
        _window = next;
        next.Closing += (_, _) =>
        {
            try { SystemThemeWatcher.UnWatch(next); } catch { }
        };
        next.Closed += (_, _) => next.Model.Dispose();
        Application.Current.MainWindow = next;
        if (old is not null)
        {
            try { SystemThemeWatcher.UnWatch(old); } catch { }
        }
        next.Show();
        old?.Close();
        // The settings object and the theme manager outlive the window: release everything the retired window and its screens subscribed to.
        if (_settings.Theme == ThemeChoice.System) SystemThemeWatcher.Watch(next, WindowBackdropType.None);
        // A rebuild only happens because the user picked a language: keyboard focus goes back to that radio button, not to the window.
        if (old is not null)
        {
            FocusAfterChange.Restore(next, "lang-" + _settings.Language);
        }
        // Trim transient startup / rebuild allocations once the UI reaches idle.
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
