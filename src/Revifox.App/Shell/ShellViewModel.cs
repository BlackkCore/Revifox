using System.ComponentModel;
using System.Windows.Input;
using Revifox.App.Data;
using Revifox.App.Resources;
using Revifox.App.Screens;

namespace Revifox.App.Shell;

/// <summary>
/// Revifox shell model: exactly five main left-sidebar tabs (Scan &amp; Boost, Tweaks, Apps, Config &amp; Updates, Undo &amp; Proof)
/// plus Settings in the sidebar footer. No separate Simple/Advanced modes.
/// </summary>
public sealed class ShellViewModel : Observable, IDisposable
{
    private readonly PropertyChangedEventHandler _onSettings;
    private ScreenViewModel _current;
    private bool _narrow;

    public ShellViewModel(AppServices services, string? start = null)
    {
        Services = services;
        var scan = new ScanBoostViewModel(services);
        Screens =
        [
            scan,
            new WinUtilTweaksViewModel(services),
            new AppsGridViewModel(services),
            new ConfigUpdatesViewModel(services),
            new UndoProofViewModel(services),
            new SettingsViewModel(services),
        ];
        AllScreens = [.. Screens];
        NavScreens = [.. Screens.Where(s => s.Key != "settings")];
        FooterScreens = [.. Screens.Where(s => s.Key == "settings")];

        _current = scan;
        if (start is not null && Resolve(start) is { } found)
            _current = found;

        services.Navigate = Go;
        NavigateCommand = new RelayCommand(p => Go((string)p!));
        ToggleRailCommand = new RelayCommand(_ => Services.Settings.RailCollapsed = !Services.Settings.RailCollapsed);

        _onSettings = (_, e) =>
        {
            if (e.PropertyName == nameof(AppSettings.RailCollapsed))
            {
                Raise(nameof(IsCompact));
                Raise(nameof(ShowFixturePill));
            }
        };
        services.Settings.PropertyChanged += _onSettings;
        _current.Refresh();
    }

    public void Dispose()
    {
        Services.Settings.PropertyChanged -= _onSettings;
        foreach (var screen in Screens) screen.Dispose();
        Services.Navigate = _ => { };
    }

    public AppServices Services { get; }
    public IReadOnlyList<ScreenViewModel> Screens { get; }
    public IReadOnlyList<ScreenViewModel> AllScreens { get; }
    public IReadOnlyList<ScreenViewModel> NavScreens { get; }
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

    public string CurrentKey => _current.Key;

    public ScreenViewModel? NavCurrent
    {
        get => FooterScreens.Contains(_current) ? null : _current;
        set { if (value is not null) Current = value; }
    }

    public ScreenViewModel? FooterCurrent
    {
        get => FooterScreens.Contains(_current) ? _current : null;
        set { if (value is not null) Current = value; }
    }

    public bool IsCompact { get => _narrow || Services.Settings.RailCollapsed; set { if (Set(ref _narrow, value)) { Raise(nameof(ShowFixturePill)); Raise(nameof(CanToggleRail)); } } }
    public bool CanToggleRail => !_narrow;

    public bool ShowFixturePill => IsFixture && !IsCompact;
    public bool IsFixture => Services.Data.Source == DataSource.Fixture;
    public string ModeBadgeTitle => IsFixture ? Strings.Get("PreviewOnlyTitle") : Strings.Format("PortableBadgeTitle", Revifox.Engine.Windows.V1.BuildInfo.Version);
    public string ModeBadgeBody => IsFixture ? Strings.Get("PreviewOnlyBody") : Strings.Get("PortableBadgeBody");

    private ScreenViewModel? Resolve(string key)
    {
        var normalized = key.ToLowerInvariant() switch
        {
            "home" or "review" or "scan" or "diagnostics" or "gaming" => "scan",
            "tweaks" or "library" => "tweaks",
            "apps" => "apps",
            "config" or "updates" => "config",
            "undo" or "history" or "changes" or "results" => "undo",
            "settings" => "settings",
            _ => key,
        };
        return Screens.FirstOrDefault(s => s.Key == normalized);
    }

    public void Go(string key)
    {
        if (Resolve(key) is not { } destination) return;
        Current = destination;
        MemoryTrimmer.AfterIdle();
    }
}
