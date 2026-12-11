using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Microsoft.Win32;

namespace Revifox.App.Screens;

/// <summary>The screens' shared templates live at application level: views are built from data templates, and a view's own XAML only sees application resources.</summary>
public static class ScreenResources
{
    private static bool _installed;

    public static void Install()
    {
        if (_installed) return;
        _installed = true;
        Application.Current.Resources.MergedDictionaries.Add(new ResourceDictionary { Source = new Uri("pack://application:,,,/Revifox.App;component/Screens/Templates.xaml") });
        Application.Current.Resources.MergedDictionaries.Add(new ResourceDictionary { Source = new Uri("pack://application:,,,/Revifox.App;component/Screens/GamingViews.xaml") });
    }
}

public partial class LibraryView : UserControl { public LibraryView() => InitializeComponent(); }

public partial class InstalledAppsView : UserControl { public InstalledAppsView() => InitializeComponent(); }

public partial class FindAppsView : UserControl { public FindAppsView() => InitializeComponent(); }

public partial class AppUpdatesView : UserControl { public AppUpdatesView() => InitializeComponent(); }

public partial class HomeView : UserControl
{
    public HomeView()
    {
        InitializeComponent();
        // Applying hides the button that had focus; leave the keyboard on what to do next.
        DataContextChanged += (_, e) =>
        {
            if (e.OldValue is HomeViewModel old) old.Optimizer.Applied -= OnApplied;
            if (e.NewValue is HomeViewModel now) now.Optimizer.Applied += OnApplied;
        };
    }

    private void OnApplied(IReadOnlySet<string> _) => FocusAfterChange.Restore(this, "review-view-results", "home-browse-library");

    /// <summary>In a narrow window the dial sits above the text instead of beside it.</summary>
    private void OnScanPanelSizeChanged(object sender, System.Windows.SizeChangedEventArgs e)
    {
        if (!e.WidthChanged) return;
        var narrow = e.NewSize.Width < 560;
        DockPanel.SetDock(Dial, narrow ? Dock.Top : Dock.Left);
        Dial.MaxWidth = Dial.MaxHeight = narrow ? 112 : double.PositiveInfinity;
        Dial.Margin = narrow ? new System.Windows.Thickness(0, 0, 0, 16) : new System.Windows.Thickness(0, 0, 28, 0);
    }

    private void OnDiscarded(object sender, System.Windows.RoutedEventArgs e) => FocusAfterChange.Restore(this, "home-optimize-selected", "home-browse-library");

    /// <summary>Optimize sits in the footer, so the preview or outcome it produces is scrolled to.</summary>
    private void OnOutcomeSizeChanged(object sender, System.Windows.SizeChangedEventArgs e)
    {
        if (sender is System.Windows.FrameworkElement { DataContext: ReviewViewModel vm } panel && (vm.HasPlan || vm.Banner is not null) && e.NewSize.Height > e.PreviousSize.Height) panel.BringIntoView();
    }
}

public partial class OverviewView : UserControl
{
    /// <summary>Below this width the summary column stacks above the rest instead of sitting beside it.</summary>
    private const double NarrowBelow = 880;

    public OverviewView()
    {
        InitializeComponent();
        SizeChanged += (_, e) => Reflow(e.NewSize.Width);
    }

    private void Reflow(double width)
    {
        var narrow = width < NarrowBelow;
        Grid.SetColumnSpan(Summary, narrow ? 2 : 1);
        Summary.Margin = narrow ? new Thickness(0, 0, 0, 12) : new Thickness(0, 0, 12, 0);
        Grid.SetRow(Right, narrow ? 1 : 0);
        Grid.SetColumn(Right, narrow ? 0 : 1);
        Grid.SetColumnSpan(Right, narrow ? 2 : 1);
        // The history and the counts stack too.
        Grid.SetColumnSpan(HistoryCard, narrow ? 2 : 1);
        HistoryCard.Margin = narrow ? new Thickness(0, 0, 0, 12) : new Thickness(0, 0, 12, 0);
        Grid.SetRow(CountsCard, narrow ? 1 : 0);
        Grid.SetColumn(CountsCard, narrow ? 0 : 1);
        Grid.SetColumnSpan(CountsCard, narrow ? 2 : 1);
    }
}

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

public partial class FindingsView : UserControl
{
    public FindingsView()
    {
        InitializeComponent();
        DataContextChanged += (_, e) =>
        {
            if (e.OldValue is FindingsViewModel old) old.FocusRequested -= OnFocusRequested;
            if (e.NewValue is FindingsViewModel now) now.FocusRequested += OnFocusRequested;
        };
    }

    private void OnFocusRequested(string findingId) => FocusAfterChange.Restore(this, findingId);

    private void OnGoHome(object sender, RoutedEventArgs e) => ((ScreenViewModel)DataContext).Services.Navigate("home");
}


public partial class ResultsView : UserControl
{
    public ResultsView() => InitializeComponent();

    private ResultsViewModel Model => (ResultsViewModel)DataContext;

    // The user's own click: put the preview text on the clipboard, or write it where they choose. Nothing is sent anywhere.
    private void OnCopy(object sender, RoutedEventArgs e)
    {
        Model.CopyText ??= text => { try { Clipboard.SetText(text); return true; } catch (System.Runtime.InteropServices.ExternalException) { return false; } };
        Model.Copy();
    }

    private void OnSave(object sender, RoutedEventArgs e)
    {
        Model.SaveText ??= text =>
        {
            var dialog = new SaveFileDialog { Filter = "Text|*.txt", FileName = "revifox-report.txt" };
            if (dialog.ShowDialog() != true) return false;
            try { File.WriteAllText(dialog.FileName, text); return true; } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
        };
        Model.Save();
    }
}

public partial class TimelineView : UserControl { public TimelineView() => InitializeComponent(); }

public partial class LiveView : UserControl { public LiveView() => InitializeComponent(); }

public partial class ChangesView : UserControl
{
    public ChangesView()
    {
        InitializeComponent();
        DataContextChanged += (_, e) =>
        {
            if (e.OldValue is ChangesViewModel old) old.FocusRequested -= OnFocusRequested;
            if (e.NewValue is ChangesViewModel now) now.FocusRequested += OnFocusRequested;
        };
    }

    private void OnFocusRequested(string id) => FocusAfterChange.Restore(this, id, "conflict");
}

public partial class StartupView : UserControl
{
    public StartupView() => InitializeComponent();

    private void OnGoHome(object sender, RoutedEventArgs e) => ((ScreenViewModel)DataContext).Services.Navigate("home");
}

public partial class SettingsView : UserControl
{
    public SettingsView()
    {
        InitializeComponent();
        DataContextChanged += (_, e) =>
        {
            // The user's own click chooses the file: nothing is written or read anywhere else.
            if (e.NewValue is not SettingsViewModel model) return;
            model.SaveText ??= text =>
            {
                var dialog = new SaveFileDialog { Filter = "Configuration|*.json", FileName = "revifox-config.json" };
                if (dialog.ShowDialog() != true) return false;
                try { File.WriteAllText(dialog.FileName, text); return true; } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
            };
            model.OpenText ??= () =>
            {
                var dialog = new OpenFileDialog { Filter = "Configuration|*.json" };
                if (dialog.ShowDialog() != true) return null;
                // Too large or unreadable: handed over as over-limit text, which the screen refuses.
                var tooBig = new string(' ', SettingsViewModel.MaxConfigChars + 1);
                try { return new FileInfo(dialog.FileName).Length <= SettingsViewModel.MaxConfigChars ? File.ReadAllText(dialog.FileName) : tooBig; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return tooBig; }
            };
        };
    }
}

/// <summary>Visible only when the changes screen has loaded, the engine answered and the journal is empty.</summary>
public sealed class EmptyChangesConverter : IMultiValueConverter
{
    public static readonly EmptyChangesConverter Instance = new();

    public object Convert(object[] values, Type targetType, object parameter, CultureInfo culture) =>
        values is [true, false, false] ? Visibility.Visible : Visibility.Collapsed;

    public object[] ConvertBack(object value, Type[] targetTypes, object parameter, CultureInfo culture) => throw new NotSupportedException();
}
