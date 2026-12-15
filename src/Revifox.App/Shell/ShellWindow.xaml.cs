using System.Globalization;
using System.Windows.Input;
using System.Windows.Threading;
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
        WindowCulture.Apply(this, CultureInfo.CurrentUICulture);
        DataContext = model;
        InitializeComponent();
        Title = Strings.Get("AppTitle");
        CaptionButtons.Name(this);
        SizeChanged += (_, e) => model.IsCompact = e.NewSize.Width < CompactBelow;
        model.IsCompact = Width < CompactBelow;
        // A shortcut that changes page can leave focus on the window itself, where a screen reader hears nothing: move it into the page.
        model.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName != nameof(ShellViewModel.Current)) return;
            Dispatcher.BeginInvoke(DispatcherPriority.ContextIdle, () =>
            {
                if (FocusManager.GetFocusedElement(this) is null or ShellWindow)
                {
                    if (!Page.MoveFocus(new TraversalRequest(FocusNavigationDirection.First)))
                        Nav.MoveFocus(new TraversalRequest(FocusNavigationDirection.First));
                }
            });
        };
    }

    public ShellViewModel Model => (ShellViewModel)DataContext;
}
