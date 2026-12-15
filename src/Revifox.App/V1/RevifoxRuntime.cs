using System.IO;
using Revifox.Engine.Windows;
using Revifox.Engine.Windows.V1;
using Revifox.Updater;
using Revifox.WinGet;

namespace Revifox.App.V1;

/// <summary>
/// Unified in-process Revifox runtime shared across all 5 main tabs and Settings.
/// Provides real elevated portable Windows 11 execution in live runs, and safe in-memory simulation in fixture runs.
/// </summary>
public sealed class RevifoxRuntime : IDisposable
{
    public INativeWindowsBackend Backend { get; }
    public RevifoxJournalStore Journal { get; }
    public ScanBoostEngine ScanBoost { get; }
    public WinUtilTweakEngine Tweaks { get; }
    public AppxRemovalEngine AppxRemoval { get; }
    public OosuLauncher Oosu { get; }
    public ConfigUpdatesEngine ConfigUpdates { get; }
    public WinGetDualContextBroker WinGetBroker { get; }
    public PortableReleaseUpdater PortableUpdater { get; }
    public bool IsSimulated { get; }

    /// <summary>Set when an untrusted history file was found and moved aside at startup; Undo &amp; Proof tells the user.</summary>
    public string? JournalNotice { get; init; }

    /// <summary>Raised whenever any tab applies or undoes an action so Undo &amp; Proof stays synchronized.</summary>
    public event Action? HistoryChanged;

    /// <summary>Shared callback so Config Backup export can include currently installed/selected WinGet app IDs.</summary>
    public Func<IReadOnlyList<string>>? GetSelectedAppIds { get; set; }

    public RevifoxRuntime(
        INativeWindowsBackend backend,
        RevifoxJournalStore journal,
        OosuLauncher? oosu = null,
        WinGetDualContextBroker? winGetBroker = null,
        PortableReleaseUpdater? portableUpdater = null,
        bool isSimulated = false,
        Func<IReadOnlyList<string>, (int ExitCode, string StdOut, string StdErr)>? interactiveWinGetOverride = null)
    {
        Backend = backend;
        Journal = journal;
        IsSimulated = isSimulated;
        ScanBoost = new ScanBoostEngine(backend, journal);
        Tweaks = new WinUtilTweakEngine(backend, journal);
        WinGetBroker = winGetBroker ?? new WinGetDualContextBroker();
        Func<IReadOnlyList<string>, (int ExitCode, string StdOut, string StdErr)>? interactiveWinGet = interactiveWinGetOverride
            ?? (isSimulated
                ? null
                : args =>
                {
                    var launcher = new WindowsDualContextWinGetLauncher();
                    var res = launcher.RunAsInteractiveUserAsync(args, TimeSpan.FromMinutes(3), CancellationToken.None).GetAwaiter().GetResult();
                    if (!res.Launched) return (-1, "", string.IsNullOrWhiteSpace(res.StdOut) ? Revifox.Core.RuntimeText.T("wg.noExe", "The WinGet program is not available.") : res.StdOut);
                    if (res.TimedOut) return (-1, res.StdOut, Revifox.Core.RuntimeText.T("wg.timeout", "The WinGet operation timed out."));
                    return (res.ExitCode, res.StdOut, "");
                });
        AppxRemoval = new AppxRemovalEngine(backend, journal, interactiveWinGet);
        Oosu = oosu ?? new OosuLauncher();
        ConfigUpdates = new ConfigUpdatesEngine(backend, journal);
        PortableUpdater = portableUpdater ?? new PortableReleaseUpdater(BuildInfo.Version, PortableReleaseUpdater.DefaultRepository);
    }

    /// <summary>
    /// Opens the Undo history in the administrator-only ProgramData folder. There is deliberately no fallback to a user-writable folder:
    /// if that folder cannot be made safe this throws and the app refuses to change Windows.
    /// </summary>
    public static RevifoxRuntime CreateLive(string? journalPath = null)
    {
        journalPath ??= TestJournalPath;
        var backend = new LiveWindowsBackend();
        if (!string.IsNullOrWhiteSpace(journalPath))
            return new RevifoxRuntime(backend, new RevifoxJournalStore(journalPath), portableUpdater: TestPortableUpdater, isSimulated: false);

        var location = JournalLocation.Prepare();
        return new RevifoxRuntime(backend, new RevifoxJournalStore(location.DatabasePath), isSimulated: false) { JournalNotice = location.Notice };
    }

    /// <summary>Test seam (InternalsVisibleTo only): lets the unit tests build a live runtime without touching the real ProgramData history folder.</summary>
    internal static string? TestJournalPath { get; set; }

    /// <summary>Test seam (InternalsVisibleTo only, used together with <see cref="TestJournalPath"/>): an updater that talks to a fake GitHub instead of the network.</summary>
    internal static PortableReleaseUpdater? TestPortableUpdater { get; set; }

    public static RevifoxRuntime CreateSimulated()
    {
        var tmpDb = Path.Combine(Path.GetTempPath(), $"revifox-sim-{Guid.NewGuid():N}.db");
        var backend = new SimulatedWindowsBackend();
        var journal = new RevifoxJournalStore(tmpDb);
        return new RevifoxRuntime(backend, journal, isSimulated: true);
    }

    private readonly object _gate = new();
    private bool _operationRunning;

    /// <summary>
    /// One change to Windows at a time, across every screen: two screens writing the same registry values, services or Undo records at once would each
    /// save the other's half-done state as its "original". Null when something is already running; dispose the result when the operation ends.
    /// </summary>
    public IDisposable? TryBeginOperation()
    {
        lock (_gate)
        {
            if (_operationRunning) return null;
            _operationRunning = true;
        }
        return new Release(this);
    }

    private sealed class Release(RevifoxRuntime owner) : IDisposable
    {
        private int _done;
        public void Dispose() { if (Interlocked.Exchange(ref _done, 1) == 0) lock (owner._gate) owner._operationRunning = false; }
    }

    public void NotifyHistoryChanged() => HistoryChanged?.Invoke();

    public void Dispose() => Journal.Dispose();
}

/// <summary>
/// Safe in-memory <see cref="INativeWindowsBackend"/> used for fixture mode and automated UI tests.
/// Never touches the real Windows registry, services, tasks, or files.
/// </summary>
public sealed class SimulatedWindowsBackend : INativeWindowsBackend
{
    private readonly Dictionary<string, (string Kind, string? Value)> _reg = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _services = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Fax"] = 2,
        ["MapsBroker"] = 2,
        ["WerSvc"] = 2,
        ["DiagTrack"] = 2,
        ["WSearch"] = 2,
        ["lfsvc"] = 3,
        ["CscService"] = 3,
        ["StorSvc"] = 2,
        ["SharedAccess"] = 3,
        ["wuauserv"] = 3,
        ["bits"] = 3,
        ["UsoSvc"] = 3,
        ["WaaSMedicSvc"] = 3,
    };
    private readonly Dictionary<string, bool> _tasks = new(StringComparer.OrdinalIgnoreCase)
    {
        [@"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator"] = true,
        [@"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser"] = true,
        [@"\Microsoft\Windows\WindowsUpdate\Scheduled Start"] = true,
        [@"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan"] = true,
        [@"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan Static Task"] = true,
        [@"\Microsoft\Windows\UpdateOrchestrator\UpdateModelTask"] = true,
        [@"\Microsoft\Windows\UpdateOrchestrator\USO_UxBroker"] = true,
        [@"\Microsoft\Windows\WaaSMedic\PerformRemediation"] = true,
    };
    private readonly List<StartupAppInfo> _startups =
    [
        new("HKCU", "OneDriveSetupPromo", @"C:\Program Files\Promo\promo.exe", true, false, "HKCU|OneDriveSetupPromo"),
        new("HKCU", "WindowsSecurityHealth", @"C:\Windows\System32\SecurityHealthSystray.exe", true, true, "HKCU|WindowsSecurityHealth"),
    ];
    private readonly List<InstalledAppxInfo> _appx =
    [
        new("Microsoft.Copilot", "Microsoft.Copilot_1.0.0_x64__8wekyb3d8bbwe", "CN=Microsoft"),
        new("Clipchamp.Clipchamp", "Clipchamp.Clipchamp_2.9.0_x64__yxz26nhyzhsrt", "CN=Clipchamp"),
        new("Microsoft.GamingServices", "Microsoft.GamingServices_1.0_x64__8wekyb3d8bbwe", "CN=Microsoft"),
    ];
    private readonly Dictionary<string, bool> _features = new(StringComparer.OrdinalIgnoreCase)
    {
        ["NetFx3"] = false,
        ["Microsoft-Windows-Subsystem-Linux"] = true,
        ["Microsoft-Hyper-V-All"] = false,
        ["Containers-DisposableClientVM"] = false,
        ["DirectPlay"] = false,
    };
    private readonly List<RestorePointEntry> _restorePoints =
    [
        new(1, "Windows Update Checkpoint", DateTimeOffset.UtcNow.AddDays(-2), "Modify Settings"),
    ];
    private readonly Dictionary<string, (string Label, string Path, long Bytes)> _cleanup = new(StringComparer.OrdinalIgnoreCase)
    {
        ["windows_temp"] = ("Windows Temp", @"C:\Windows\Temp", 140L * 1024 * 1024),
        ["user_temp"] = ("User Temp", @"C:\Users\Demo\AppData\Local\Temp", 280L * 1024 * 1024),
        ["windows_prefetch"] = ("Windows Prefetch", @"C:\Windows\Prefetch", 32L * 1024 * 1024),
        ["d3d_cache"] = ("DirectX Shader Cache", @"C:\Users\Demo\AppData\Local\D3DSCache", 420L * 1024 * 1024),
    };
    private uint _nextSeq = 2;

    public SimulatedWindowsBackend()
    {
        _reg[@"HKCU\System\GameConfigStore\GameDVR_Enabled"] = ("DWord", "1");
        _reg[@"HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR\AppCaptureEnabled"] = ("DWord", "1");
        _reg[@"HKCU\Software\Microsoft\GameBar\AutoGameModeEnabled"] = ("DWord", "0");
        _reg[@"HKCU\Software\Microsoft\GameBar\AllowAutoGameMode"] = ("DWord", "0");
        _reg[@"HKCU\Control Panel\Desktop\WindowMetrics\MinAnimate"] = ("String", "1");
    }

    public InteractiveUserInfo InteractiveUser { get; } = new("S-1-5-21-0-0-0-1001", @"C:\Users\Demo", "S-1-5-21-0-0-0-1001", true, 1);

    private static string RegKey(string hive, string path, string name) => $"{hive}\\{path}\\{name}";

    public RegistryValueSnapshot ReadRegistry(string hive, string path, string name) =>
        _reg.TryGetValue(RegKey(hive, path, name), out var v)
            ? new(hive, path, name, v.Kind, v.Value, Existed: true)
            : new(hive, path, name, "None", null, Existed: false);

    public bool WriteRegistry(string hive, string path, string name, string valueKind, string? value, bool removeValue = false)
    {
        var k = RegKey(hive, path, name);
        if (removeValue || value == "<RemoveEntry>" || valueKind == "Remove")
            _reg.Remove(k);
        else
            _reg[k] = (valueKind, value);
        return true;
    }

    // Mirrors the SCM: the delayed flag only means something for start type 2, and setting any other start type clears it.
    private readonly HashSet<string> _delayed = new(StringComparer.OrdinalIgnoreCase) { "MapsBroker" };

    public ServiceStateSnapshot ReadService(string serviceName) =>
        _services.TryGetValue(serviceName, out var st) ? new(serviceName, st, true, st == 2 ? _delayed.Contains(serviceName) : null) : new(serviceName, -1, false);

    public bool SetServiceStartType(string serviceName, int startType, bool stopIfDisabling = false, bool startIfEnabling = false, bool? delayedAutoStart = null)
    {
        if (!_services.ContainsKey(serviceName)) return false;
        if (startType == 2 && (delayedAutoStart ?? _delayed.Contains(serviceName))) _delayed.Add(serviceName); else _delayed.Remove(serviceName);
        _services[serviceName] = startType;
        return true;
    }

    public TaskStateSnapshot ReadScheduledTask(string taskPath) =>
        _tasks.TryGetValue(taskPath, out var en) ? new(taskPath, en, true) : new(taskPath, false, false);

    public bool SetScheduledTaskEnabled(string taskPath, bool enabled)
    {
        if (!_tasks.ContainsKey(taskPath)) return false;
        _tasks[taskPath] = enabled;
        return true;
    }

    // One in-memory adapter so DNS presets apply and undo in fixture mode without touching the real network settings.
    private string[] _simDnsV4 = [], _simDnsV6 = [];
    private const string SimAdapterId = "{00000000-0000-4000-8000-000000000001}";

    public IReadOnlyList<DnsAdapterState> ReadDnsAdapters() => [new(SimAdapterId, "Simulated Ethernet", 1, 1, _simDnsV4, _simDnsV6)];

    public bool SetDnsServers(string adapterId, IReadOnlyList<string> v4, IReadOnlyList<string> v6)
    {
        if (!string.Equals(adapterId, SimAdapterId, StringComparison.OrdinalIgnoreCase)) return false;
        _simDnsV4 = [.. v4];
        _simDnsV6 = [.. v6];
        return true;
    }

    public IReadOnlyList<string> EnumerateTaskPaths(string folder) => [.. _tasks.Keys.Where(k => k.StartsWith(folder, StringComparison.OrdinalIgnoreCase))];

    public IReadOnlyList<StartupAppInfo> EnumerateStartupApps() => _startups.ToList();

    public StartupStateSnapshot ReadStartupState(string scope, string name)
    {
        var m = _startups.FirstOrDefault(s => s.Scope.Equals(scope, StringComparison.OrdinalIgnoreCase) && s.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        return m is null ? new(scope, name, false, false) : new(scope, name, m.IsEnabled, true);
    }

    public bool SetStartupEnabled(string scope, string name, bool enabled)
    {
        var idx = _startups.FindIndex(s => s.Scope.Equals(scope, StringComparison.OrdinalIgnoreCase) && s.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (idx < 0) return false;
        _startups[idx] = _startups[idx] with { IsEnabled = enabled };
        return true;
    }

    public IReadOnlyList<InstalledAppxInfo> EnumerateAppxPackages() => _appx.ToList();

    public bool RemoveAppxPackage(string packageNamePattern)
    {
        var clean = packageNamePattern.Trim('*');
        if (AppxRemovalCatalog.IsProtectedPackage(clean)) return false;
        return _appx.RemoveAll(a => a.Name.Contains(clean, StringComparison.OrdinalIgnoreCase)) >= 0;
    }

    public IReadOnlyList<CleanupCategoryInfo> MeasureCleanupCategories() =>
        _cleanup.Select(kv => new CleanupCategoryInfo(kv.Key, kv.Value.Label, kv.Value.Path, kv.Value.Bytes)).ToList();

    public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanCleanupCategory(string categoryId)
    {
        if (!_cleanup.TryGetValue(categoryId, out var c) || c.Bytes <= 0) return (0, 0, 0);
        var freed = c.Bytes;
        _cleanup[categoryId] = (c.Label, c.Path, 0);
        return (freed, 24, 1);
    }

    public long MeasureSafeTempAndCacheBytes(out IReadOnlyList<(string Label, string Path, long Bytes)> breakdown)
    {
        var cats = MeasureCleanupCategories();
        breakdown = cats.Select(c => (c.Label, c.Path, c.Bytes)).ToList();
        return cats.Sum(c => c.Bytes);
    }

    public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanSafeTempAndCaches()
    {
        long freed = 0;
        int deleted = 0, skipped = 0;
        foreach (var key in _cleanup.Keys.ToList())
        {
            var (f, d, s) = CleanCleanupCategory(key);
            freed += f; deleted += d; skipped += s;
        }
        return (freed, deleted, skipped);
    }

    public (int ExitCode, string StdOut, string StdErr) RunSystemTool(string executableName, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default) =>
        (0, "Simulated OK", "");

    public string? ReadWindowsEdition() => "Professional";

    public bool? ReadOptionalFeatureEnabled(string featureName, CancellationToken ct = default) =>
        _features.TryGetValue(featureName, out var v) ? v : false;

    public (bool Ok, bool RebootRequired, string Detail) SetOptionalFeatureEnabled(string featureName, bool enable, CancellationToken ct = default)
    {
        _features[featureName] = enable;
        return (true, false, "Simulated feature updated.");
    }

    public IReadOnlyList<RestorePointEntry> ListRestorePoints() => _restorePoints.OrderByDescending(r => r.SequenceNumber).ToList();

    public RestorePointBatchDecision AttemptCreateRestorePoint(string description, bool enableProtectionIfOff)
    {
        var seq = _nextSeq++;
        _restorePoints.Add(new RestorePointEntry(seq, description, DateTimeOffset.UtcNow, "Modify Settings"));
        return new(RestorePointOutcome.Created, true, seq, $"Created Windows restore point #{seq}.", "3-5% of system drive", false);
    }

    public bool DeleteRestorePoint(uint sequenceNumber) => _restorePoints.RemoveAll(r => r.SequenceNumber == sequenceNumber) > 0;

    public DiagnosticsSnapshot CollectDiagnostics() => new(
        CpuUsagePercent: 14.5,
        RamUsedGb: 7.8,
        RamTotalGb: 16.0,
        RamUsagePercent: 48.8,
        CpuTempCelsius: 49.0,
        GpuTempCelsius: null,
        SystemDriveSummary: @"C:\ 185.4 GB free of 476.0 GB",
        SystemDriveFreeGb: 185.4,
        SystemDriveTotalGb: 476.0,
        SsdHealthStatus: "NVMe SSD: Healthy",
        BootTimeSeconds: 18.4,
        TopProcesses:
        [
            new("chrome", 4120, 612.4, 24.1),
            new("Discord", 5824, 294.2, 11.7),
            new("explorer", 2048, 128.0, 9.3),
        ],
        UltimatePerformanceAvailable: true,
        ActivePowerPlanName: "Balanced",
        BackgroundProcessCount: 112);

    public void BroadcastSettingsChange() { }
    public void RestartExplorer() { }
}
