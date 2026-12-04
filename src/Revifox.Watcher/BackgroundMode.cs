using System.Runtime.InteropServices;

namespace Revifox.Watcher;

internal static partial class BackgroundMode
{
    private const uint ProcessModeBackgroundBegin = 0x00100000;

    /// <summary>Lowers CPU and I/O priority so the watcher never inflates the boot it measures.</summary>
    public static void Enter() =>
        // Non-fatal: a failure only means we run at normal priority, so the return value is ignored.
        _ = SetPriorityClass(GetCurrentProcess(), ProcessModeBackgroundBegin);

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll")]
    private static partial int SetPriorityClass(nint hProcess, uint dwPriorityClass);
}
