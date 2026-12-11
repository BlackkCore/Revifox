using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Media;

namespace Revifox.App.Design;

/// <summary>WPF only marks a live region; it announces nothing until the event is raised.</summary>
internal sealed class Announcer(FrameworkElement owner, Func<string> text)
{
    /// <summary>Test seam: what was handed to screen readers.</summary>
    internal static event Action<string>? Announced;
    private string _last = "";

    /// <summary>Call when the words or the element's own visibility change. Raised at once: a queued call would hold a closed page.</summary>
    public void Changed()
    {
        var said = Shown(owner) ? text().Trim() : "";
        var repeat = said == _last;
        _last = said;
        // A page that is only just being built is read by navigation, not announced.
        if (repeat || said.Length == 0 || !owner.IsLoaded) return;
        Announced?.Invoke(said);
        // Without a screen reader there is nobody to tell, and no reason to create a peer.
        if (!AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged)) return;
        (UIElementAutomationPeer.FromElement(owner) ?? UIElementAutomationPeer.CreatePeerForElement(owner))?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }

    private static bool Shown(DependencyObject? d)
    {
        for (; d is not null; d = VisualTreeHelper.GetParent(d))
            if (d is UIElement { Visibility: not Visibility.Visible }) return false;
        return true;
    }
}

/// <summary>A status line that screen readers hear when it changes.</summary>
public sealed class LiveText : TextBlock
{
    private readonly Announcer _announcer;
    public LiveText() => _announcer = new(this, () => Text);

    // TextBlock seals OnPropertyChanged, so the two properties are watched through their metadata.
    static LiveText()
    {
        TextProperty.OverrideMetadata(typeof(LiveText), new FrameworkPropertyMetadata("", (d, _) => ((LiveText)d)._announcer?.Changed()));
        VisibilityProperty.OverrideMetadata(typeof(LiveText), new FrameworkPropertyMetadata(Visibility.Visible, (d, _) => ((LiveText)d)._announcer?.Changed()));
    }
}

/// <summary>"Working" bar. With Windows animations off it stays still and is still reported as indeterminate.</summary>
public sealed class BusyBar : ProgressBar
{
    public BusyBar()
    {
        SetResourceReference(StyleProperty, typeof(ProgressBar));
        IsIndeterminate = true;
        Loaded += (_, _) => Follow();
        IsVisibleChanged += (_, _) => Follow();
        Follow();
    }

    private void Follow()
    {
        if (DesignTheme.AnimationsEnabled) { ClearValue(TemplateProperty); return; }
        var still = new FrameworkElementFactory(typeof(Border));
        still.SetResourceReference(Border.BackgroundProperty, "Ph.Stroke.Strong");
        Template = new ControlTemplate(typeof(ProgressBar)) { VisualTree = still };
    }
}
