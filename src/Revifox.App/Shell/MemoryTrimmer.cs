using System.Runtime;
using System.Windows;
using System.Windows.Threading;

namespace Revifox.App.Shell;

/// <summary>
/// Gives memory back after a screen change, once the UI is idle: a window that has shown a few screens has left their temporary objects on the managed
/// heap, and the runtime may not collect them for a long time on a machine with a large cache. One blocking, compacting collection per change is a few
/// milliseconds and keeps the working set inside the spec section 10 budget. It runs at idle priority, never during input or rendering.
/// </summary>
public static class MemoryTrimmer
{
    private static bool _scheduled;

    public static void AfterIdle()
    {
        if (_scheduled || Application.Current?.Dispatcher is not { } dispatcher) return;
        _scheduled = true;
        dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, () =>
        {
            _scheduled = false;
            GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
            GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
        });
    }
}
