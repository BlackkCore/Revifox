using System.ComponentModel;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed record BannerView(BannerKind Kind, string Prefix, string Message)
{
    public static BannerView Note(string message) => new(BannerKind.Info, Strings.Get("BannerPrefixNote"), message);
    public static BannerView Heads(string message) => new(BannerKind.Caution, Strings.Get("BannerPrefixHeadsUp"), message);
    public static BannerView Problem(string message) => new(BannerKind.Critical, Strings.Get("BannerPrefixProblem"), message);
    public static BannerView Good(string message) => new(BannerKind.Positive, Strings.Get("BannerPrefixAllGood"), message);
}

/// <summary>A screen of the shell: one view model, one view (matched by a data template). Strings are read when the model is built (the UI culture is fixed per window).</summary>
public abstract class ScreenViewModel : Observable, IDisposable
{
    private readonly PropertyChangedEventHandler _onSettings;

    protected ScreenViewModel(AppServices services)
    {
        Services = services;
        _onSettings = (_, e) =>
        {
            if (e.PropertyName != nameof(AppSettings.Mode)) return;
            Raise(nameof(IsAdvanced));
            OnModeChanged();
        };
        services.Settings.PropertyChanged += _onSettings;
    }

    /// <summary>The settings object outlives every window (a language switch rebuilds the window), so a retired screen must let go of it or it keeps refreshing and stays in memory.</summary>
    public virtual void Dispose() => Services.Settings.PropertyChanged -= _onSettings;

    public AppServices Services { get; }
    public abstract string Key { get; }
    public abstract string Title { get; }
    public abstract SymbolRegular Symbol { get; }
    public bool IsAdvanced => Services.Settings.Mode == UiMode.Advanced;

    /// <summary>Reloads what the screen shows. Called when the screen is shown and when Simple/Advanced changes.</summary>
    public virtual void Refresh() { }

    protected virtual void OnModeChanged() => Refresh();
}

/// <summary>One destination of the navigation that shows several screens as tabs, one at a time.</summary>
public sealed class HubViewModel : ScreenViewModel
{
    private readonly string _key, _titleKey;
    private ScreenViewModel _selected;

    public HubViewModel(AppServices services, string key, string titleKey, SymbolRegular symbol, params ScreenViewModel[] tabs) : base(services)
    {
        (_key, _titleKey, Symbol, Tabs, _selected) = (key, titleKey, symbol, tabs, tabs[0]);
    }

    public override string Key => _key;
    public override string Title => Strings.Get(_titleKey);
    public override SymbolRegular Symbol { get; }
    public IReadOnlyList<ScreenViewModel> Tabs { get; }
    public bool HasTabs => Tabs.Count > 1;

    public ScreenViewModel Selected
    {
        get => _selected;
        // The tab list pushes null while it swaps its items: that is not a choice.
        set { if (value is not null && Set(ref _selected, value)) value.Refresh(); }
    }

    /// <summary>Picks a tab without loading it, for a hub that is about to be shown (showing it loads the tab).</summary>
    public void Preselect(ScreenViewModel tab) => Set(ref _selected, tab, nameof(Selected));

    public override void Refresh() => _selected.Refresh();

    // Every tab follows Simple/Advanced itself.
    protected override void OnModeChanged() { }

    public override void Dispose()
    {
        foreach (var tab in Tabs) tab.Dispose();
        base.Dispose();
    }
}

/// <summary>Stands in for a destination that is built in a later milestone.</summary>
