using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using Wpf.Ui.Controls;

namespace Revifox.App.Design;

public enum ChipLook { Solid, Outline, Dashed }

public enum Tone { Neutral, Accent, Positive, Caution, Critical }

/// <summary>What a chip says: words always, plus a glyph and a fill style so no meaning rides on colour alone.</summary>
public sealed record ChipSpec(string Text, SymbolRegular Symbol, ChipLook Look, Tone Tone, string? Hint = null)
{
    public string AutomationName => Hint is null ? Text : $"{Text}. {Hint}";
}

/// <summary>
/// Base of the design-system controls: a lookless Control whose template lives in Controls.xaml. It is not a tab stop (screen readers
/// browse it as a group named by <see cref="AutomationText"/>); interactive children keep their own focus and names.
/// </summary>
public abstract class PhControl : Control
{
    protected PhControl()
    {
        Focusable = false;
        IsTabStop = false;
    }

    /// <summary>Spoken name of the whole control (a group); built from the same strings that are on screen.</summary>
    public abstract string AutomationText { get; }

    protected override AutomationPeer OnCreateAutomationPeer() => new PhPeer(this);

    internal bool EffectivelyVisible()
    {
        for (DependencyObject? d = this; d is not null; d = System.Windows.Media.VisualTreeHelper.GetParent(d))
            if (d is UIElement { Visibility: not Visibility.Visible }) return false;
        return true;
    }

    protected static DependencyProperty Prop<TOwner, T>(string name, T? defaultValue = default, Action<PhControl, T?>? changed = null) =>
        DependencyProperty.Register(name, typeof(T), typeof(TOwner),
            new FrameworkPropertyMetadata(defaultValue, (d, e) => { changed?.Invoke((PhControl)d, (T?)e.NewValue); ((PhControl)d).RaiseNameChanged(); }));

    private void RaiseNameChanged()
    {
        if (UIElementAutomationPeer.FromElement(this) is { } peer)
            peer.RaisePropertyChangedEvent(System.Windows.Automation.AutomationElementIdentifiers.NameProperty, null, AutomationText);
    }

    private sealed class PhPeer(PhControl owner) : FrameworkElementAutomationPeer(owner)
    {
        protected override string GetClassNameCore() => owner.GetType().Name;
        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Group;
        // An explicit AutomationProperties.Name on the element still wins (base implementation checks it first).
        protected override string GetNameCore() => base.GetNameCore() is { Length: > 0 } n ? n : owner.AutomationText;
        // A collapsed or hidden component must not be read out: it is not in the visual tree the user sees, so it leaves the screen reader's tree too.
        protected override bool IsContentElementCore() => owner.EffectivelyVisible();
        protected override bool IsControlElementCore() => owner.EffectivelyVisible();
    }
}

/// <summary>Small labelled marker: evidence quality, severity, reversibility, confidence, cause. Look (solid / outline / dashed) is part of the meaning.</summary>
public sealed class Chip : PhControl
{
    public static readonly DependencyProperty SpecProperty = Prop<Chip, ChipSpec?>(nameof(Spec), null, (d, v) => ((Chip)d).Apply(v));
    public static readonly DependencyProperty IsDashedProperty = DependencyProperty.Register(nameof(IsDashed), typeof(bool), typeof(Chip), new PropertyMetadata(false));

    public ChipSpec? Spec { get => (ChipSpec?)GetValue(SpecProperty); set => SetValue(SpecProperty, value); }
    public bool IsDashed { get => (bool)GetValue(IsDashedProperty); private set => SetValue(IsDashedProperty, value); }

    public override string AutomationText => Spec?.AutomationName ?? "";

    // Brushes are theme tokens referenced by key, so a theme switch re-colours the chip without touching it.
    private void Apply(ChipSpec? spec)
    {
        if (spec is null) return;
        var tone = spec.Tone switch
        {
            Tone.Accent => "Ph.Accent", Tone.Positive => "Ph.Positive", Tone.Caution => "Ph.Caution", Tone.Critical => "Ph.Critical", _ => "Ph.Text.Primary",
        };
        IsDashed = spec.Look == ChipLook.Dashed;
        // Quiet by default: a soft fill for the strongest claim, a thin outline for a plain statement, dashes for a provisional one.
        if (spec.Look == ChipLook.Solid)
            SetResourceReference(BackgroundProperty, spec.Tone == Tone.Neutral ? "Ph.Surface.Sunken" : tone + ".Soft");
        else
            ClearValue(BackgroundProperty);
        SetResourceReference(BorderBrushProperty, spec.Look == ChipLook.Dashed ? "Ph.Stroke.Strong" : "Ph.Stroke.Subtle");
        SetResourceReference(ForegroundProperty, tone);
    }
}
