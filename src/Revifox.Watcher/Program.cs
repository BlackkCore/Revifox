using Revifox.Core;
using Revifox.Storage;
using Revifox.Watcher;
using Revifox.Windows.Security;

const int WatchdogSeconds = 30;

// T4 DLL hijacking mitigation: restrict Win32 DLL search order before loading SQLite or any native dependency.
NativeDllHardening.Apply();

var runtimeMode = AppPaths.DetectRuntimeMode(Environment.ProcessPath);
if (!WatcherRun.TryParseArgs(args, runtimeMode, out var dbPath, out var machineOnly))
{
    Console.WriteLine("usage: Revifox.Watcher.exe [--installed | --machine-only | --db <path>]");
    return 1;
}

if (!machineOnly && DirectoryAclGuard.IsCurrentProcessServiceAccount())
    machineOnly = true;

BackgroundMode.Enter();
using var watchdog = new Timer(_ => WatcherRun.OnTimeout(Console.WriteLine, Environment.Exit), null, TimeSpan.FromSeconds(WatchdogSeconds), Timeout.InfiniteTimeSpan);

try
{
    if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(dbPath).IsCompliant)
    {
        Console.WriteLine("error=ReparsePointRefused");
        return 1;
    }

    // M7-2: checkpoint WAL -> DELETE on close so standard users with read-only permissions on the admin-owned
    // measurements directory can read measurements.db without needing write access for -shm/-wal files.
    using var store = MeasurementStore.Open(dbPath, readOnly: false, checkpointToDeleteOnClose: true);
    var summary = WatcherRun.Execute(WatcherInputs.Windows(), store, TimeProvider.System, machineOnly);
    store.EnforceSizeCap();
    Console.WriteLine(WatcherRun.Summary(summary));
    return WatcherRun.ExitCodeFor(summary.Run.BootPerfStatus);
}
catch (Exception ex)
{
    // Type name only: messages can contain paths or names.
    Console.WriteLine($"error={ex.GetType().Name}");
    return 1;
}
