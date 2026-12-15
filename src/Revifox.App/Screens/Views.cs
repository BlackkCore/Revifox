using System.Windows;
using System.Windows.Controls;

namespace Revifox.App.Screens;

public partial class SettingsView : UserControl { public SettingsView() => InitializeComponent(); }

/// <summary>Keeps keyboard focus on the thing the user just acted on when a list is rebuilt, instead of letting it fall back to the window.</summary>
public static class FocusAfterChange
{
    public static void Restore(DependencyObject root, string automationId, string? fallbackId = null)
    {
        // Run after the rebuilt list has been laid out.
        ((UIElement)root).Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded, () =>
        {
            var target = Find(root, automationId) ?? (fallbackId is null ? null : Find(root, fallbackId));
            target?.Focus();
        });
    }

    private static UIElement? Find(DependencyObject root, string id)
    {
        for (var i = 0; i < System.Windows.Media.VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = System.Windows.Media.VisualTreeHelper.GetChild(root, i);
            if (child is UIElement { Focusable: true, IsVisible: true, IsEnabled: true } e && System.Windows.Automation.AutomationProperties.GetAutomationId(e) == id) return e;
            if (Find(child, id) is { } nested) return nested;
        }
        return null;
    }
}
