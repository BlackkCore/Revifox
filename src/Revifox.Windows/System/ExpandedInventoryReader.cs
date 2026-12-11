using System.Diagnostics;
using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Bounds for one expanded read-only inventory pass.</summary>
public sealed record ExpandedInventoryOptions
{
    public const string CollectorVersion = "scan-03/1.1.0";
    public int MaxServices { get; init; } = 512;
    public int MaxScheduledTasks { get; init; } = 512;
    public bool IncludeUserAppView { get; init; } = true;
    public TimeSpan FreshnessWindow { get; init; } = TimeSpan.FromMinutes(15);
}

/// <summary>
/// bounded read-only inventory reader covering Windows services, scheduled tasks,
/// installed applications (<see cref="InstalledAppReader"/>), and active process counters
/// (<see cref="IProcessCounterSource"/>) beyond the startup slice.
/// Missing or unsupported target scopes stay strictly <see cref="InventoryActionScope.ReadOnlyDiagnostic"/>,
/// and absent process samples stay <see cref="ObservedActivityState.NotObservedInSample"/> (never "unused").
/// </summary>
public static class ExpandedInventoryReader
{
    public const string CapabilityServiceInventory = "inventory.services";
    public const string CapabilityScheduledTaskInventory = "inventory.scheduled_tasks";
    public const string CapabilityAppInventory = "inventory.installed_apps";

    private const RegistryHive Hklm = RegistryHive.LocalMachine;
    private const RegistryView View64 = RegistryView.Registry64;
    private const string ServicesRoot = @"SYSTEM\CurrentControlSet\Services";
    private const string TaskTreeRoot = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";

    public static ExpandedInventorySnapshot Read(
        IRegistryReader registry,
        IProcessCounterSource? processSource = null,
        TimeProvider? clock = null,
        ExpandedInventoryOptions? options = null,
        string? scanId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(registry);
        var opts = options ?? new ExpandedInventoryOptions();
        var time = clock ?? TimeProvider.System;
        var now = time.GetUtcNow();
        var expires = now + (opts.FreshnessWindow > TimeSpan.Zero ? opts.FreshnessWindow : TimeSpan.FromMinutes(15));
        var effectiveScan = string.IsNullOrWhiteSpace(scanId) ? "inv-" + Guid.NewGuid().ToString("N")[..10] : scanId;
        var sw = Stopwatch.StartNew();

        if (cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            return new ExpandedInventorySnapshot(effectiveScan, now, sw.Elapsed, Canceled: true,
                SourceStatus.NotAvailable, [], SourceStatus.NotAvailable, [], SourceStatus.NotAvailable, [], SourceStatus.NotAvailable, 0, []);
        }

        // 1. Active process counters (optional; absent samples never mean "unused").
        var procResult = processSource is null
            ? ReaderResult<IReadOnlyList<ProcessCounterSample>>.NotAvailable([])
            : processSource.ReadSnapshot(cancellationToken);
        var activeExes = procResult.Status == SourceStatus.Ok
            ? procResult.Data.Where(p => p.CounterStatus == SourceStatus.Ok && !string.IsNullOrWhiteSpace(p.ExecutableFileName))
                .Select(p => p.ExecutableFileName)
                .ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            return new ExpandedInventorySnapshot(effectiveScan, now, sw.Elapsed, Canceled: true,
                SourceStatus.NotAvailable, [], SourceStatus.NotAvailable, [], SourceStatus.NotAvailable, [], procResult.Status, 0, []);
        }

        // 2. Bounded read-only Windows services enumeration.
        var (svcStatus, services) = ReadServices(registry, activeExes, procResult.Status, Math.Max(1, opts.MaxServices), cancellationToken);

        // 3. Bounded read-only scheduled task tree enumeration (top-level + 1 level bounded, strictly read-only).
        var (taskStatus, tasks) = ReadScheduledTasks(registry, Math.Max(1, opts.MaxScheduledTasks), cancellationToken);

        // 4. Installed apps via existing InstalledAppReader.
        var appRead = InstalledAppReader.ReadDetailed(registry, includeUserView: opts.IncludeUserAppView);
        var apps = appRead.Apps.Where(a => !a.IsUpdate && !a.IsSystemComponent).ToList();

        sw.Stop();
        var evidence = new List<EvidenceRecord>
        {
            new(
                $"{effectiveScan}:svc", EvidenceRecord.CurrentSchema, effectiveScan, now, sw.Elapsed, expires,
                ExpandedInventoryOptions.CollectorVersion, CapabilityServiceInventory, "machine:services", EvidenceScope.Machine,
                "Registry:Services", $"count={services.Count};autoStart={services.Count(s => s.StartTypeCode == 2)}", "items",
                MapStatus(svcStatus)),
            new(
                $"{effectiveScan}:tasks", EvidenceRecord.CurrentSchema, effectiveScan, now, sw.Elapsed, expires,
                ExpandedInventoryOptions.CollectorVersion, CapabilityScheduledTaskInventory, "machine:tasks", EvidenceScope.Machine,
                "Registry:TaskCache", $"count={tasks.Count};scope=read-only", "items",
                MapStatus(taskStatus)),
            new(
                $"{effectiveScan}:apps", EvidenceRecord.CurrentSchema, effectiveScan, now, sw.Elapsed, expires,
                ExpandedInventoryOptions.CollectorVersion, CapabilityAppInventory, "machine:apps", opts.IncludeUserAppView ? EvidenceScope.User : EvidenceScope.Machine,
                "InstalledAppReader", $"count={apps.Count}", "items",
                MapStatus(appRead.Status)),
        };

        return new ExpandedInventorySnapshot(
            effectiveScan, now, sw.Elapsed, Canceled: false,
            svcStatus, services, taskStatus, tasks, appRead.Status, apps,
            procResult.Status, procResult.Status == SourceStatus.Ok ? procResult.Data.Count : 0, evidence);
    }

    private static (SourceStatus Status, IReadOnlyList<ServiceInventoryItem> Items) ReadServices(
        IRegistryReader reg,
        HashSet<string> activeExes,
        SourceStatus procStatus,
        int maxServices,
        CancellationToken ct)
    {
        var names = reg.SubKeyNames(Hklm, View64, ServicesRoot);
        if (names.Status != SourceStatus.Ok) return (names.Status, []);

        var list = new List<ServiceInventoryItem>(Math.Min(names.Data.Count, maxServices));
        foreach (var name in names.Data)
        {
            if (ct.IsCancellationRequested || list.Count >= maxServices) break;
            if (string.IsNullOrWhiteSpace(name)) continue;

            var key = ServicesRoot + @"\" + name;
            var typeNum = reg.ReadNumber(Hklm, View64, key, "Type");
            // Only Win32 services (0x10 own process, 0x20 share process); skip kernel/FS drivers.
            if (typeNum.Status != SourceStatus.Ok || typeNum.Data is null || (typeNum.Data.Value & 0x30) == 0)
                continue;

            var start = reg.ReadNumber(Hklm, View64, key, "Start");
            var delayed = reg.ReadNumber(Hklm, View64, key, "DelayedAutostart");
            var img = reg.ReadString(Hklm, View64, key, "ImagePath");
            var imgFp = img.Status == SourceStatus.Ok && !string.IsNullOrWhiteSpace(img.Data)
                ? EvidenceRecord.PrivacySafeFingerprint("svc-img", img.Data)
                : null;
            var exe = img.Status == SourceStatus.Ok ? StartupDiscoveryCollector.ExtractExecutableFileName(img.Data) : null;

            var activity = procStatus == SourceStatus.AccessDenied
                ? ObservedActivityState.CountersDenied
                : exe is not null && activeExes.Contains(exe)
                    ? ObservedActivityState.ObservedActive
                    : ObservedActivityState.NotObservedInSample; // NEVER infer "unused"!

            list.Add(new ServiceInventoryItem(
                ServiceName: name,
                StartTypeCode: start.Status == SourceStatus.Ok && start.Data.HasValue ? (int)start.Data.Value : null,
                DelayedAutoStart: delayed.Status == SourceStatus.Ok && delayed.Data is > 0,
                ImageFingerprint: imgFp,
                ExecutableFileName: exe,
                Activity: activity,
                ActionScope: InventoryActionScope.ReadOnlyDiagnostic,
                Quality: EvidenceQuality.Reported));
        }

        return (SourceStatus.Ok, list);
    }

    private static (SourceStatus Status, IReadOnlyList<ScheduledTaskInventoryItem> Items) ReadScheduledTasks(
        IRegistryReader reg,
        int maxTasks,
        CancellationToken ct)
    {
        var root = reg.SubKeyNames(Hklm, View64, TaskTreeRoot);
        if (root.Status != SourceStatus.Ok) return (root.Status, []);

        var list = new List<ScheduledTaskInventoryItem>(Math.Min(root.Data.Count, maxTasks));
        foreach (var name in root.Data)
        {
            if (ct.IsCancellationRequested || list.Count >= maxTasks) break;
            if (string.IsNullOrWhiteSpace(name)) continue;

            var capName = name.Length <= 128 ? name : name[..128];
            list.Add(new ScheduledTaskInventoryItem(
                TaskPathHash: EvidenceRecord.PrivacySafeFingerprint("task-tree", name),
                DisplayName: capName,
                ActionScope: InventoryActionScope.ReadOnlyDiagnostic,
                Quality: EvidenceQuality.Reported));
        }
        return (SourceStatus.Ok, list);
    }

    private static EvidenceQuality MapStatus(SourceStatus status) => status switch
    {
        SourceStatus.Ok => EvidenceQuality.Reported,
        SourceStatus.AccessDenied => EvidenceQuality.Denied,
        _ => EvidenceQuality.Unknown,
    };
}
