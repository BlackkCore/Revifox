using System.Globalization;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Wpf.Ui.Controls;

namespace Revifox.App.Shell;

public partial class ShellWindow : FluentWindow
{
    /// <summary>Width below which the navigation keeps only its icons.</summary>
    public const double CompactBelow = 860;

    public ShellWindow(ShellViewModel model)
    {
        ScreenResources.Install();
        WindowCulture.Apply(this, CultureInfo.CurrentUICulture);
        DataContext = model;
        InitializeComponent();
        Title = Strings.Get("AppTitle");
        CaptionButtons.Name(this);
        SizeChanged += (_, e) => model.IsCompact = e.NewSize.Width < CompactBelow;
        model.IsCompact = Width < CompactBelow;
    }

    public ShellViewModel Model => (ShellViewModel)DataContext;
}
