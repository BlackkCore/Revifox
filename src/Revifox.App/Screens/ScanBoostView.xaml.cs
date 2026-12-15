using System.Windows;
using System.Windows.Controls;

namespace Revifox.App.Screens;

public partial class ScanBoostView : UserControl
{
    public ScanBoostView() => InitializeComponent();

    private void OnDiagnosticsExpanded(object sender, RoutedEventArgs e)
    {
        if (DataContext is ScanBoostViewModel vm)
            _ = vm.EnsureDiagnosticsLoadedAsync();
    }
}
