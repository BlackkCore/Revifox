using System.Windows;
using System.Windows.Automation;
using System.Windows.Media;
using Revifox.App.Resources;
using Wpf.Ui.Controls;

namespace Revifox.App.Design;

/// <summary>WPF-UI's window caption buttons ship without names, so a screen reader would say "button". This gives them their spoken names in the current language.</summary>
public static class CaptionButtons
{
    public static void Name(Window window)
    {
        void Apply() => Walk(window);
        window.Loaded += (_, _) => Apply();
        window.StateChanged += (_, _) => Apply();
        window.ContentRendered += (_, _) => Apply();
    }

    private static void Walk(DependencyObject d)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(d); i++)
        {
            var child = VisualTreeHelper.GetChild(d, i);
            if (child is TitleBarButton button && button.ButtonType is var t && t is TitleBarButtonType.Minimize or TitleBarButtonType.Maximize or TitleBarButtonType.Restore or TitleBarButtonType.Close)
                AutomationProperties.SetName(button, Strings.Get("Caption" + t));
            Walk(child);
        }
    }
}
