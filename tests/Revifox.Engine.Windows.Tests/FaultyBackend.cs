using Revifox.Engine.Windows;
using Revifox.Engine.Windows.V1;

namespace Revifox.Engine.Windows.Tests;

/// <summary>
/// In-memory Windows with fault injection: registry writes, services, tasks and DNS adapters can each be made to fail, so partial-failure and Undo
/// paths are tested for real. Never touches the machine it runs on.
/// </summary>
internal sealed class FaultyBackend : INativeWindowsBackend
{
    private readonly Dictionary<string, (string Kind, string? Value)> _reg = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _svcs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, bool> _tasks = new(StringComparer.OrdinalIgnoreCase);

    public HashSet<string> FailRegistryNames { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> FailServices { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> FailTasks { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> FailDnsAdapters { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<DnsAdapterState> DnsAdapters { get; } = [];
    public List<string> TaskPathsFound { get; } = [];
    public List<string> Log { get; } = [];

    public FaultyBackend Reg(string hive, string path, string name, string kind, string? value) { _reg[Key(hive, path, name)] = (kind, value); return this; }
    public FaultyBackend Svc(string name, int start) { _svcs[name] = start; return this; }
    public FaultyBackend Task(string path, bool enabled) { _tasks[path] = enabled; return this; }
    public string? RegValue(string hive, string path, string name) => _reg.TryGetValue(Key(hive, path, name), out var v) ? v.Value : null;
    public int? SvcStart(string name) => _svcs.TryGetValue(name, out var s) ? s : null;
    public bool? TaskEnabled(string path) => _tasks.TryGetValue(path, out var e) ? e : null;

    private static string Key(string h, string p, string n) => $"{h}\\{p}\\{n}";

    public InteractiveUserInfo InteractiveUser => new("S-1-5-21-0-0-0-1001", @"C:\Users\Test", "S-1-5-21-0-0-0-1001", true, 1);

    public RegistryValueSnapshot ReadRegistry(string hive, string path, string name) =>
        _reg.TryGetValue(Key(hive, path, name), out var v) ? new(hive, path, name, v.Kind, v.Value, true) : new(hive, path, name, "None", null, false);

    public bool WriteRegistry(string hive, string path, string name, string valueKind, string? value, bool removeValue = false)
    {
        if (FailRegistryNames.Contains(name)) return false;
        if (removeValue || value == "<RemoveEntry>" || valueKind == "Remove") _reg.Remove(Key(hive, path, name));
        else _reg[Key(hive, path, name)] = (valueKind, value);
        return true;
    }

    public ServiceStateSnapshot ReadService(string serviceName) =>
        _svcs.TryGetValue(serviceName, out var s) ? new(serviceName, s, true) : new(serviceName, -1, false);

    public bool SetServiceStartType(string serviceName, int startType, bool stopIfDisabling = false, bool startIfEnabling = false, bool? delayedAutoStart = null)
    {
        if (FailServices.Contains(serviceName) || !_svcs.ContainsKey(serviceName)) return false;
        _svcs[serviceName] = startType;
        return true;
    }

    public TaskStateSnapshot ReadScheduledTask(string taskPath) =>
        _tasks.TryGetValue(taskPath, out var e) ? new(taskPath, e, true) : new(taskPath, false, false);

    public bool SetScheduledTaskEnabled(string taskPath, bool enabled)
    {
        if (FailTasks.Contains(taskPath) || !_tasks.ContainsKey(taskPath)) return false;
        _tasks[taskPath] = enabled;
        return true;
    }

    public IReadOnlyList<string> EnumerateTaskPaths(string folder) => [.. TaskPathsFound.Where(t => t.StartsWith(folder, StringComparison.OrdinalIgnoreCase))];

    public IReadOnlyList<DnsAdapterState> ReadDnsAdapters() => [.. DnsAdapters];

    public bool SetDnsServers(string adapterId, IReadOnlyList<string> v4, IReadOnlyList<string> v6)
    {
        var i = DnsAdapters.FindIndex(a => a.Id.Equals(adapterId, StringComparison.OrdinalIgnoreCase));
        Log.Add($"dns {adapterId} v4=[{string.Join(",", v4)}] v6=[{string.Join(",", v6)}]");
        if (i < 0 || FailDnsAdapters.Contains(adapterId)) return false;
        DnsAdapters[i] = DnsAdapters[i] with { V4 = [.. v4], V6 = DnsAdapters[i].V6Index is null ? DnsAdapters[i].V6 : [.. v6] };
        return true;
    }

    public IReadOnlyList<StartupAppInfo> EnumerateStartupApps() => [];
    public StartupStateSnapshot ReadStartupState(string scope, string name) => new(scope, name, false, false);
    public bool SetStartupEnabled(string scope, string name, bool enabled) => true;
    public IReadOnlyList<InstalledAppxInfo> EnumerateAppxPackages() => [];
    public bool RemoveAppxPackage(string packageNamePattern) => true;
    public IReadOnlyList<CleanupCategoryInfo> MeasureCleanupCategories() => [];
    public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanCleanupCategory(string categoryId) => (0, 0, 0);
    public long MeasureSafeTempAndCacheBytes(out IReadOnlyList<(string Label, string Path, long Bytes)> breakdown) { breakdown = []; return 0; }
    public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanSafeTempAndCaches() => (0, 0, 0);
    public (int ExitCode, string StdOut, string StdErr) RunSystemTool(string executableName, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default) { Log.Add(executableName + " " + string.Join(' ', args)); return (0, "", ""); }
    public string? ReadWindowsEdition() => "Professional";
    public bool? ReadOptionalFeatureEnabled(string featureName, CancellationToken ct = default) => false;
    public (bool Ok, bool RebootRequired, string Detail) SetOptionalFeatureEnabled(string featureName, bool enable, CancellationToken ct = default) => (true, false, "OK");
    public IReadOnlyList<RestorePointEntry> ListRestorePoints() => [];
    public RestorePointBatchDecision AttemptCreateRestorePoint(string description, bool enableProtectionIfOff) => new(RestorePointOutcome.Created, true, 1, "Created", "Created", false);
    public bool DeleteRestorePoint(uint sequenceNumber) => true;
    public DiagnosticsSnapshot CollectDiagnostics() => new(9.0, 9.9, 15.7, 63, null, null, @"C:\ 345.2 GB free of 464.7 GB", 345.2, 464.7, "Healthy", 18.4, [], true, "Balanced", 120);
    public void BroadcastSettingsChange() { }
    public void RestartExplorer() { }
}
