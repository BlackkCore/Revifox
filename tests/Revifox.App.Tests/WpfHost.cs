using System.Runtime.ExceptionServices;
using System.Threading;
using System.Windows;
using System.Windows.Threading;

namespace Revifox.App.Tests;

/// <summary>
/// One STA thread with the single Application WPF allows per process. Every UI test runs its work through <see cref="Invoke"/>, so test classes
/// can run in parallel without fighting over the Application, and the UI thread's culture never leaks into other tests.
/// </summary>
public static class WpfHost
{
    private static readonly Lazy<Dispatcher> Host = new(Start);

    private static Dispatcher Start()
    {
        Dispatcher? dispatcher = null;
        using var ready = new ManualResetEventSlim();
        var thread = new Thread(() =>
        {
            var app = new App { SkipProductStartup = true };
            app.InitializeComponent();
            // What the product loads before any view, in its order (the templates look up theme values), so no test depends on another having run.
            Revifox.App.Design.DesignTheme.Install(Revifox.App.Design.ThemeVariant.Light);
            Revifox.App.Screens.ScreenResources.Install();
            app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            dispatcher = Dispatcher.CurrentDispatcher;
            ready.Set();
            Dispatcher.Run();
        }) { IsBackground = true, Name = "WpfHost" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        ready.Wait();
        return dispatcher!;
    }

    // One test body on the UI thread at a time. Tests pump nested frames (Dispatcher.Invoke at Background/ApplicationIdle); without this gate a
    // parallel class's queued Invoke ran inside that pump, mid-test, and changed the shared theme / reduced-motion / high-contrast state under it.
    private static readonly SemaphoreSlim Gate = new(1, 1);

    public static void Invoke(Action action)
    {
        if (Host.Value.CheckAccess()) { action(); return; } // already inside a test body on the UI thread
        ExceptionDispatchInfo? failure = null;
        Gate.Wait();
        try
        {
            Host.Value.Invoke(() =>
            {
                var culture = (System.Globalization.CultureInfo.CurrentCulture, System.Globalization.CultureInfo.CurrentUICulture);
                try { action(); }
                catch (Exception ex) { failure = ExceptionDispatchInfo.Capture(ex); }
                finally { (System.Globalization.CultureInfo.CurrentCulture, System.Globalization.CultureInfo.CurrentUICulture) = culture; }
            });
            // Drain what the test queued (deferred builds, idle GC, Loaded callbacks) so it cannot fire inside the next test's pump.
            Host.Value.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
        }
        finally { Gate.Release(); }
        failure?.Throw();
    }

    public static T Invoke<T>(Func<T> func)
    {
        T result = default!;
        Invoke(() => result = func());
        return result;
    }
}
