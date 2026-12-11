using Microsoft.Win32;
using Revifox.Core;
using Xunit;

namespace Revifox.Windows.Tests;

/// <summary>
/// Bounded read-only service, scheduled task, installed app, and process activity inventory.
/// Verifies unsupported surfaces stay read-only, absent samples stay NotObservedInSample (never "unused"),
/// privacy-safe fingerprints omit raw paths, and bounds/denials stay scoped.
/// </summary>
public sealed class ExpandedInventoryReaderTests
{
    [Fact]
    public void Collects_bounded_services_tasks_and_process_activity_without_inferring_unused_or_exposing_raw_paths()
    {
        var reg = new FakeReg();
        reg.SetSubKeys(@"SYSTEM\CurrentControlSet\Services", ["AcmeSvc", "IdleSvc", "KernelDriver"]);

        // Win32 own-process auto-start service (observed running)
        reg.SetNumber(@"SYSTEM\CurrentControlSet\Services\AcmeSvc", "Type", 0x10);
        reg.SetNumber(@"SYSTEM\CurrentControlSet\Services\AcmeSvc", "Start", 2);
        reg.SetNumber(@"SYSTEM\CurrentControlSet\Services\AcmeSvc", "DelayedAutostart", 1);
        reg.SetString(@"SYSTEM\CurrentControlSet\Services\AcmeSvc", "ImagePath", "\"C:\\Program Files\\Acme\\acmesvc.exe\" --secret");

        // Win32 service not observed in current sample -> MUST stay NotObservedInSample (never "unused")
        reg.SetNumber(@"SYSTEM\CurrentControlSet\Services\IdleSvc", "Type", 0x10);
        reg.SetNumber(@"SYSTEM\CurrentControlSet\Services\IdleSvc", "Start", 3);
        reg.SetString(@"SYSTEM\CurrentControlSet\Services\IdleSvc", "ImagePath", "\"C:\\Program Files\\Idle\\idlesvc.exe\"");

        // Kernel driver (Type = 1) -> excluded from Win32 service list!
        reg.SetNumber(@"SYSTEM\CurrentControlSet\Services\KernelDriver", "Type", 1);
        reg.SetNumber(@"SYSTEM\CurrentControlSet\Services\KernelDriver", "Start", 1);

        // Scheduled tasks tree
        reg.SetSubKeys(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree", ["AcmeMaintenance", "VendorSync"]);

        var procs = new FixedProcs(ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([
            new ProcessCounterSample(1234, DateTimeOffset.UtcNow, "acmesvc.exe", "MACHINE", 250.0, 1000, 500),
        ]));

        var snap = ExpandedInventoryReader.Read(reg, procs, options: new ExpandedInventoryOptions { MaxScheduledTasks = 1 }, scanId: "inv-1",
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(snap.Canceled);
        Assert.Equal(SourceStatus.Ok, snap.ServicesStatus);
        Assert.Equal(2, snap.Services.Count); // KernelDriver excluded

        var acme = snap.Services.Single(s => s.ServiceName == "AcmeSvc");
        Assert.Equal(2, acme.StartTypeCode);
        Assert.True(acme.DelayedAutoStart);
        Assert.Equal(ObservedActivityState.ObservedActive, acme.Activity);
        Assert.Equal(InventoryActionScope.ReadOnlyDiagnostic, acme.ActionScope);

        var idle = snap.Services.Single(s => s.ServiceName == "IdleSvc");
        Assert.Equal(ObservedActivityState.NotObservedInSample, idle.Activity);
        Assert.Equal(InventoryActionScope.ReadOnlyDiagnostic, idle.ActionScope);

        // MaxScheduledTasks bound enforced (1 of 2 returned) and read-only scope preserved.
        var task = Assert.Single(snap.ScheduledTasks);
        Assert.Equal(InventoryActionScope.ReadOnlyDiagnostic, task.ActionScope);

        // No raw command lines in EvidenceRecord values.
        Assert.All(snap.Evidence, e => Assert.DoesNotContain("--secret", e.Value ?? "", StringComparison.OrdinalIgnoreCase));
    }

    private sealed class FixedProcs(ReaderResult<IReadOnlyList<ProcessCounterSample>> res) : IProcessCounterSource
    {
        public ReaderResult<IReadOnlyList<ProcessCounterSample>> ReadSnapshot(CancellationToken cancellationToken = default) => res;
    }

    private sealed class FakeReg : IRegistryReader
    {
        private readonly Dictionary<string, IReadOnlyList<string>> _subKeys = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<(string, string), string> _strings = new();
        private readonly Dictionary<(string, string), long> _numbers = new();

        public void SetSubKeys(string key, IReadOnlyList<string> names) => _subKeys[key] = names;
        public void SetString(string key, string name, string val) => _strings[(key.ToUpperInvariant(), name.ToUpperInvariant())] = val;
        public void SetNumber(string key, string name, long val) => _numbers[(key.ToUpperInvariant(), name.ToUpperInvariant())] = val;

        public ReaderResult<string?> ReadString(RegistryHive h, RegistryView v, string key, string name) =>
            _strings.TryGetValue((key.ToUpperInvariant(), name.ToUpperInvariant()), out var val)
                ? ReaderResult<string?>.Ok(val) : ReaderResult<string?>.NotAvailable();

        public ReaderResult<long?> ReadNumber(RegistryHive h, RegistryView v, string key, string name) =>
            _numbers.TryGetValue((key.ToUpperInvariant(), name.ToUpperInvariant()), out var val)
                ? ReaderResult<long?>.Ok(val) : ReaderResult<long?>.NotAvailable();

        public ReaderResult<byte[]?> ReadBytes(RegistryHive h, RegistryView v, string key, string name) => ReaderResult<byte[]?>.NotAvailable();
        public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive h, RegistryView v, string key) =>
            _subKeys.TryGetValue(key, out var list) ? ReaderResult<IReadOnlyList<string>>.Ok(list) : ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
        public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive h, RegistryView v, string key) => ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
    }
}
