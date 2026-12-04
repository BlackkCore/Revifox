using System.ComponentModel;
using System.Windows.Data;
using System.Windows.Input;
using Revifox.App.Data;
using Revifox.App.Resources;
using Revifox.App.Screens;

namespace Revifox.App.Shell;

/// <summary>The window's model: the nine screens in plan order (Startup is last so Ctrl+1..8 keep their keys; the navigation lists it under Check), which one is showing, and the global Simple/Advanced switch.</summary>
public sealed class ShellViewModel : Observable, IDisposable
{
    private readonly PropertyChangedEventHandler _onSettings;
    private ScreenViewModel _current;
    private bool _compact;

    public ShellViewModel(AppServices services, string? start = null)
    {
        Services = services;
        Screens =
        [
            new HomeViewModel(services), new FindingsViewModel(services), new ReviewViewModel(services), new ResultsViewModel(services),
            new TimelineViewModelScreen(services), new LiveViewModel(services), new ChangesViewModel(services), new SettingsViewModel(services),
            new StartupViewModel(services),
        ];
        ScreensView = new ListCollectionView(Screens.Where(s => s.Key != "settings").ToList());
        FooterScreens = [.. Screens.Where(s => s.Key == "settings")];
        ScreensView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(ScreenViewModel.Group)));
        _current = Screens.FirstOrDefault(s => s.Key == start) ?? Screens[0];
        services.Navigate = Go;
        NavigateCommand = new RelayCommand(p => Go((string)p!));
        _onSettings = (_, e) =>
        {
            if (e.PropertyName != nameof(AppSettings.Mode)) return;
            Raise(nameof(IsSimple)); Raise(nameof(IsAdvancedMode));
        };
        services.Settings.PropertyChanged += _onSettings;
        _current.Refresh();
    }

    /// <summary>Called when the window is retired (language switch): the settings object outlives it, so every subscription made for it is released here.</summary>
    public void Dispose()
    {
        Services.Settings.PropertyChanged -= _onSettings;
        foreach (var screen in Screens) screen.Dispose();
        Services.Navigate = _ => { };
    }

    public AppServices Services { get; }
    public IReadOnlyList<ScreenViewModel> Screens { get; }
    public ICommand NavigateCommand { get; }

    /// <summary>The same screens grouped for the navigation list (Check, Fix and undo, App). Items keep their order inside a group; Ctrl+1..9 follow <see cref="Screens"/>.</summary>
    public ICollectionView ScreensView { get; private set; } = null!;
    /// <summary>Settings sits apart at the bottom of the sidebar.</summary>
    public IReadOnlyList<ScreenViewModel> FooterScreens { get; private set; } = [];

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

    /// <summary>True when the window is narrow: the navigation keeps its icons and drops the labels (they stay as names and tooltips).</summary>
    public bool IsCompact { get => _compact; set { if (Set(ref _compact, value)) Raise(nameof(ShowFixturePill)); } }

    public bool IsSimple { get => Services.Settings.Mode == UiMode.Simple; set { if (value) Services.Settings.Mode = UiMode.Simple; } }
    public bool IsAdvancedMode { get => Services.Settings.Mode == UiMode.Advanced; set { if (value) Services.Settings.Mode = UiMode.Advanced; } }

    /// <summary>Always labelled for fixture data (spec 7: illustrative numbers are labelled); live data needs no label.</summary>
    public bool ShowFixturePill => IsFixture && !IsCompact;
    public bool IsFixture => Services.Data.Source == DataSource.Fixture;
    public string ModeBadgeTitle => Strings.Get(Services.DiagnosisOnly ? "DiagnosisOnlyTitle" : "PreviewOnlyTitle");
    public string ModeBadgeBody => Strings.Get(Services.DiagnosisOnly ? "DiagnosisOnlyBody" : "PreviewOnlyBody");

    public void Go(string key)
    {
        if (Screens.FirstOrDefault(s => s.Key == key) is { } screen) { Current = screen; MemoryTrimmer.AfterIdle(); }
    }
}
