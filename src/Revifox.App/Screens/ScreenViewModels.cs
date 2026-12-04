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
            Refresh();
        };
        services.Settings.PropertyChanged += _onSettings;
    }

    /// <summary>The settings object outlives every window (a language switch rebuilds the window), so a retired screen must let go of it or it keeps refreshing and stays in memory.</summary>
    public virtual void Dispose() => Services.Settings.PropertyChanged -= _onSettings;

    public AppServices Services { get; }
    public abstract string Key { get; }
    public abstract string Title { get; }
    public abstract SymbolRegular Symbol { get; }
    /// <summary>Resource key of the navigation group this screen sits under (Check, Fix and undo, App).</summary>
    public virtual string GroupKey => "NavGroupCheck";
    public string Group => Strings.Get(GroupKey);
    public bool IsAdvanced => Services.Settings.Mode == UiMode.Advanced;

    /// <summary>Reloads what the screen shows. Called when the screen is shown and when Simple/Advanced changes.</summary>
    public virtual void Refresh() { }
}
