using System.ComponentModel;
using System.Windows.Input;
using Revifox.App.Data;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Wpf.Ui.Controls;

namespace Revifox.App.Shell;

/// <summary>The window's model: the seven destinations, which one is showing, and the global Simple/Advanced switch.</summary>
public sealed class ShellViewModel : Observable, IDisposable
{
    private readonly PropertyChangedEventHandler _onSettings;
    private readonly Action _onMode;
    private ScreenViewModel _current;
    private bool _narrow;

    public ShellViewModel(AppServices services, string? start = null)
    {
        Services = services;
        var home = new HomeViewModel(services);
        Screens =
        [
            home,
            new LibraryViewModel(services),
            new HubViewModel(services, "apps", "NavApps", SymbolRegular.Apps24, new InstalledAppsViewModel(services), new FindAppsViewModel(services), new AppUpdatesViewModel(services)),
            new HubViewModel(services, "gaming", "NavGaming", SymbolRegular.Games24,
                new GamingSessionViewModel(services), new GamingGlobalViewModel(services), new GamingProfilesViewModel(services), new GamingBenchmarksViewModel(services)),
            new HubViewModel(services, "diagnostics", "NavDiagnostics", SymbolRegular.Stethoscope24,
                new OverviewViewModel(services), new FindingsViewModel(services), new HardwareViewModel(services), new TimelineViewModelScreen(services), new LiveViewModel(services),
                new BenchmarksViewModel(services), new StartupViewModel(services)),
            new HubViewModel(services, "history", "NavHistory", SymbolRegular.History24, new ChangesViewModel(services), new ResultsViewModel(services)),
            new SettingsViewModel(services),
        ];
        AllScreens = [.. Screens.SelectMany(s => s is HubViewModel h ? h.Tabs : [s])];
        NavScreens = [.. Screens.Where(s => s.Key != "settings")];
        FooterScreens = [.. Screens.Where(s => s.Key == "settings")];
        _current = home;
        if (start is not null && Resolve(start) is { } found)
        {
            (_current, var tab) = found;
            if (tab is not null) ((HubViewModel)_current).Preselect(tab);
        }
        services.Navigate = Go;
        NavigateCommand = new RelayCommand(p => Go((string)p!));
        ToggleRailCommand = new RelayCommand(_ => Services.Settings.RailCollapsed = !Services.Settings.RailCollapsed);
        _onSettings = (_, e) =>
        {
            if (e.PropertyName == nameof(AppSettings.Mode)) { Raise(nameof(IsSimple)); Raise(nameof(IsAdvancedMode)); }
            else if (e.PropertyName == nameof(AppSettings.RailCollapsed)) { Raise(nameof(IsCompact)); Raise(nameof(ShowFixturePill)); }
        };
        services.Settings.PropertyChanged += _onSettings;
        _onMode = () => { Raise(nameof(ModeBadgeTitle)); Raise(nameof(ModeBadgeBody)); };
        services.Engine.ChangesAllowedChanged += _onMode;
        _current.Refresh();
    }

    /// <summary>Called when the window is retired (language switch): the settings object outlives it, so every subscription made for it is released here.</summary>
    public void Dispose()
    {
        Services.Settings.PropertyChanged -= _onSettings;
        Services.Engine.ChangesAllowedChanged -= _onMode;
        foreach (var screen in Screens) screen.Dispose();
        Services.Navigate = _ => { };
    }

    public AppServices Services { get; }
    /// <summary>The destinations, in navigation and Ctrl+1..7 order.</summary>
    public IReadOnlyList<ScreenViewModel> Screens { get; }
    /// <summary>Every page: destinations without tabs, and every tab of the others.</summary>
    public IReadOnlyList<ScreenViewModel> AllScreens { get; }
    public IReadOnlyList<ScreenViewModel> NavScreens { get; }
    /// <summary>Settings sits apart at the bottom of the sidebar.</summary>
    public IReadOnlyList<ScreenViewModel> FooterScreens { get; }
    public ICommand NavigateCommand { get; }
    public ICommand ToggleRailCommand { get; }

    public ScreenViewModel Current
    {
        get => _current;
        set
        {
            if (value is not null && Set(ref _current, value))
            {
                Raise(nameof(NavCurrent));
                Raise(nameof(FooterCurrent));
                value.Refresh();
            }
        }
    }

    /// <summary>The key of the page being shown: the selected tab of a destination that has tabs.</summary>
    public string CurrentKey => _current is HubViewModel hub ? hub.Selected.Key : _current.Key;

    /// <summary>The selected item in the main list, or null whenever the current screen is in the footer.</summary>
    public ScreenViewModel? NavCurrent
    {
        get => FooterScreens.Contains(_current) ? null : _current;
        set { if (value is not null) Current = value; }
    }

    /// <summary>The selected item in the footer list, or null whenever the current screen is outside the footer.</summary>
    public ScreenViewModel? FooterCurrent
    {
        get => FooterScreens.Contains(_current) ? _current : null;
        set { if (value is not null) Current = value; }
    }

    /// <summary>The navigation keeps its icons and drops the labels: because the window is narrow, or because the user collapsed it.</summary>
    public bool IsCompact { get => _narrow || Services.Settings.RailCollapsed; set { if (Set(ref _narrow, value)) { Raise(nameof(ShowFixturePill)); Raise(nameof(CanToggleRail)); } } }
    public bool CanToggleRail => !_narrow;

    public bool IsSimple { get => Services.Settings.Mode == UiMode.Simple; set { if (value) Services.Settings.Mode = UiMode.Simple; } }
    public bool IsAdvancedMode { get => Services.Settings.Mode == UiMode.Advanced; set { if (value) Services.Settings.Mode = UiMode.Advanced; } }

    /// <summary>Always labelled for fixture data (spec 7: illustrative numbers are labelled); live data needs no label.</summary>
    public bool ShowFixturePill => IsFixture && !IsCompact;
    public bool IsFixture => Services.Data.Source == DataSource.Fixture;
    public string ModeBadgeTitle => Strings.Get(ModeBadge.Title);
    public string ModeBadgeBody => Strings.Get(ModeBadge.Body);

    // What the engine itself reported, never what the app asked for. "Allowed" still means every change waits for its own approval.
    private (string Title, string Body) ModeBadge => Services.DiagnosisOnly || Services.Engine.IsDiagnosisOnly ? ("DiagnosisOnlyTitle", "DiagnosisOnlyBody")
        : Services.Engine.ChangesAllowed switch
        {
            true => ("ModeLiveTitle", "ModeLiveBody"),
            false => ("ModeOffTitle", "ModeOffBody"),
            null => IsFixture ? ("PreviewOnlyTitle", "PreviewOnlyBody") : ("ModeUnknownTitle", "ModeUnknownBody"),
        };

    /// <summary>Takes a destination key or a page key, including the keys of the pre-1.1 screens.</summary>
    private (ScreenViewModel Destination, ScreenViewModel? Tab)? Resolve(string key)
    {
        if (key == "review") key = "home"; // preview and confirmation happen on Home
        foreach (var hub in Screens.OfType<HubViewModel>())
            if (hub.Tabs.FirstOrDefault(t => t.Key == key) is { } tab) return (hub, tab);
        return Screens.FirstOrDefault(s => s.Key == key) is { } screen ? (screen, null) : null;
    }

    public void Go(string key)
    {
        if (Resolve(key) is not { } found) return;
        var (destination, tab) = found;
        if (tab is not null)
        {
            var hub = (HubViewModel)destination;
            if (_current == hub) hub.Selected = tab; else hub.Preselect(tab);
        }
        Current = destination;
        MemoryTrimmer.AfterIdle();
    }
}
