using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace Revifox.App.Design;

/// <summary>
/// Arrow keys inside a radio group: Down/Right (Up/Left) select and focus the next (previous) button of the group and wrap around, as Windows radio groups do.
/// A group is one tab stop (the checked button); this is how the others are reached. Left and Right swap under right-to-left, so the arrow points where the button is.
/// </summary>
public static class RadioNavigation
{
    public static readonly DependencyProperty EnabledProperty = DependencyProperty.RegisterAttached("Enabled", typeof(bool), typeof(RadioNavigation),
        new PropertyMetadata(false, (d, e) =>
        {
            if (d is not RadioButton radio) return;
            radio.PreviewKeyDown -= OnKeyDown;
            if (e.NewValue is true) radio.PreviewKeyDown += OnKeyDown;
        }));

    public static bool GetEnabled(DependencyObject d) => (bool)d.GetValue(EnabledProperty);

    public static void SetEnabled(DependencyObject d, bool value) => d.SetValue(EnabledProperty, value);

    private static void OnKeyDown(object sender, KeyEventArgs e)
    {
        var radio = (RadioButton)sender;
        var rtl = radio.FlowDirection == FlowDirection.RightToLeft;
        var step = e.Key switch
        {
            Key.Down => 1,
            Key.Up => -1,
            Key.Right => rtl ? -1 : 1,
            Key.Left => rtl ? 1 : -1,
            _ => 0,
        };
        if (step == 0 || (Keyboard.Modifiers & (ModifierKeys.Alt | ModifierKeys.Control)) != 0) return;

        var group = Siblings(radio);
        if (group.Count < 2) return;
        var index = group.IndexOf(radio);
        var next = group[(index + step + group.Count) % group.Count];
        next.IsChecked = true;
        next.Focus();
        e.Handled = true;
    }

    private static List<RadioButton> Siblings(RadioButton radio)
    {
        var parent = LogicalTreeHelper.GetParent(radio);
        if (parent is null) return [];
        return [.. LogicalTreeHelper.GetChildren(parent).OfType<RadioButton>()
            .Where(r => r.GroupName == radio.GroupName && r.IsEnabled && r.Visibility == Visibility.Visible)];
    }
}
