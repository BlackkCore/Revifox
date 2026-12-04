using System.Globalization;
using System.Windows;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Wpf.Ui.Controls;

namespace Revifox.App.Shell;

/// <summary>The first-launch welcome. It uses only bundled resources; the browser opens only from a click on Join.</summary>
public partial class WelcomeWindow : FluentWindow
{
    private readonly Action<string> _openLink;

    public WelcomeWindow(Action<string> openLink)
    {
        _openLink = openLink;
        ScreenResources.Install();
        WindowCulture.Apply(this, CultureInfo.CurrentUICulture);
        InitializeComponent();
        Title = Strings.Get("WelcomeTitle");
        CaptionButtons.Name(this);
    }

    private void OnJoin(object sender, RoutedEventArgs e)
    {
        Close();
        _openLink(Branding.TelegramUrl);
    }

    private void OnLater(object sender, RoutedEventArgs e) => Close();
}
