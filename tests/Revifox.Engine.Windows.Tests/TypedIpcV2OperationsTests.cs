using Revifox.Catalog;
using Revifox.Core;
using Revifox.Core.Apps;
using Revifox.Core.Optimization;
using Revifox.Engine;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class TypedIpcV2OperationsTests
{
    private static readonly Guid TestNicGuid = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly Guid TestMsiGuid = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");

    [Fact]
    public void OperationCodec_roundtrips_all_five_v2_operations_and_rejects_malformed_inputs()
    {
        Operation[] ops =
        [
            new SetNetworkDns { Interface = new(TestNicGuid.ToString("D")), Preset = NetworkDnsPreset.Cloudflare },
            new SetWindowsOptionalFeature { Feature = new("TelnetClient"), State = EnabledState.Disabled },
            new RemoveProvisionedPackage { Package = new("Vendor.SampleApp_1.0.0.0_x64__abc") },
            new UninstallMsiProduct { Product = new(TestMsiGuid.ToString("D")), Scope = MsiRemovalScope.Machine64 },
            new SetPerAppGpuPreference { App = new("game-token-1"), Preference = GpuPreferenceMode.HighPerformance },
        ];

        foreach (var op in ops)
        {
            var encoded = OperationCodec.Encode(op);
            var decoded = OperationCodec.Decode(encoded);
            Assert.Equal(op, decoded);
            Assert.Null(OperationInfo.Validate(decoded));
        }

        Assert.NotNull(OperationInfo.Validate(new SetNetworkDns { Interface = new("not-a-guid"), Preset = NetworkDnsPreset.Dhcp }));
        Assert.NotNull(OperationInfo.Validate(new UninstallMsiProduct { Product = new("not-a-guid"), Scope = MsiRemovalScope.Machine64 }));
        Assert.Throws<FormatException>(() => OperationCodec.Decode("SetNetworkDns|11111111-2222-3333-4444-555555555555|1.2.3.4"));
    }

    [Fact]
    public void SetNetworkDns_applies_verifies_and_restores_exact_original_dhcp_state()
    {
        var current = new NetworkDnsConfiguration(TestNicGuid, "Ethernet", "Ethernet", true, false, false, true, [], [], "fp-dhcp");
        var dnsStore = new WindowsNetworkDnsStore(
            probeImpl: g => g == TestNicGuid ? current : null,
            netshRunner: args =>
            {
                if (args.Contains("source=static"))
                    current = current with { DhcpEnabled = false, Ipv4DnsServers = ["1.1.1.1", "1.0.0.1"], Fingerprint = "fp-cf" };
                else if (args.Contains("source=dhcp"))
                    current = current with { DhcpEnabled = true, Ipv4DnsServers = [], Fingerprint = "fp-dhcp" };
                return (0, "");
            });

        var adapter = new WindowsSystemAdapter(networkDns: dnsStore);
        var op = new SetNetworkDns { Interface = new(TestNicGuid.ToString("D")), Preset = NetworkDnsPreset.Cloudflare };

        Assert.NotNull(adapter.Find(OperationKind.SetNetworkDns, op.Interface.Value));
        var before = adapter.Detect(op);
        Assert.Equal(Vocabulary.DnsDhcp, before.Value);

        var apply = adapter.Apply(op, MutationPrecondition.Expecting(before));
        Assert.True(apply.IsOk, apply.Reason);
        Assert.True(adapter.Verify(op, before).IsOk);

        var applied = adapter.Detect(op);
        Assert.Equal(Vocabulary.DnsForPreset(NetworkDnsPreset.Cloudflare), applied.Value);

        var undo = adapter.Undo(op, before, MutationPrecondition.Expecting(applied));
        Assert.True(undo.IsOk, undo.Reason);
        Assert.Equal(Vocabulary.DnsDhcp, adapter.Detect(op).Value);
    }

    [Fact]
    public void SetWindowsOptionalFeature_enforces_allowlist_and_restores_prior_state()
    {
        var enabled = true;
        var servicing = new WindowsServicingStore((tool, args, _) =>
        {
            if (args.Contains("/Get-FeatureInfo")) return (0, $"State : {(enabled ? "Enabled" : "Disabled")}", "", false);
            if (args.Contains("/Disable-Feature")) enabled = false;
            else if (args.Contains("/Enable-Feature")) enabled = true;
            return (0, "", "", false);
        });
        var adapter = new WindowsSystemAdapter(servicing: servicing, allowForwardServicing: true,
            servicingPreconditions: () => new ServicingPreconditions(true, false, 10L << 30));

        Assert.Null(adapter.Find(OperationKind.SetWindowsOptionalFeature, "Windows-Defender-Default-Definitions"));
        Assert.NotNull(adapter.Find(OperationKind.SetWindowsOptionalFeature, "TelnetClient"));

        var op = new SetWindowsOptionalFeature { Feature = new("TelnetClient"), State = EnabledState.Disabled };
        var before = adapter.Detect(op);
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), before.Value);

        Assert.True(adapter.Apply(op, MutationPrecondition.Expecting(before)).IsOk);
        Assert.True(adapter.Verify(op, before).IsOk);

        var applied = adapter.Detect(op);
        Assert.True(adapter.Undo(op, before, MutationPrecondition.Expecting(applied)).IsOk);
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), adapter.Detect(op).Value);
    }

    [Fact]
    public void RemoveProvisionedPackage_reconciles_absence_and_is_not_reversible()
    {
        var present = true;
        const string pkg = "Vendor.SampleApp_1.0.0.0_x64__abc";
        var store = new WindowsProvisionedPackageStore((args, _) =>
        {
            if (args.Contains("/Get-ProvisionedAppxPackages"))
            {
                var body = present ? $"DisplayName : SampleApp\nVersion : 1.0.0.0\nPackageName : {pkg}\n\n" : "";
                return (0, body + "The operation completed successfully.", "", false);
            }
            if (args.Contains("/Remove-ProvisionedAppxPackage")) { present = false; return (0, "", "", false); }
            return (1, "", "unexpected", false);
        });

        var adapter = new WindowsSystemAdapter(provisionedPackages: store);
        var op = new RemoveProvisionedPackage { Package = new(pkg) };

        Assert.NotNull(adapter.Find(OperationKind.RemoveProvisionedPackage, pkg));
        var before = adapter.Detect(op);
        Assert.Equal(Vocabulary.Present("1.0.0.0"), before.Value);

        var apply = adapter.Apply(op, MutationPrecondition.Expecting(before));
        Assert.True(apply.IsOk, apply.Reason);
        Assert.True(adapter.Verify(op, before).IsOk);
        Assert.Equal(AdapterOutcome.NotApplicable, adapter.Undo(op, before, MutationPrecondition.Expecting(adapter.Detect(op))).Outcome);
        var dir = Directory.CreateTempSubdirectory("revifox-v2-prov-");
        try
        {
            using var journal = ChangeJournal.Open(new AdminDataDirectory(dir.FullName, enforceAdminAcl: false));
            var row = journal.Plan("b1", 0, "e1", 0, op, Reversibility.NotReversible, []);
            journal.RecordOriginal(row.ChangeId, before);
            journal.Transition(row.ChangeId, ChangeState.Applying);
            journal.Transition(row.ChangeId, ChangeState.Applied);
            journal.Transition(row.ChangeId, ChangeState.Verified);
            Assert.Equal(UndoVerdict.NotReversible, new UndoService(journal, adapter).Undo(row.ChangeId, UndoOptions.Live).Verdict);
        }
        finally { dir.Delete(recursive: true); }
    }

    [Fact]
    public void UninstallMsiProduct_uses_braced_guid_refuses_other_user_and_is_not_reversible()
    {
        var installed = true;
        var msiStore = new WindowsMsiRemovalStore(
            presenceProbe: (guid, scope, view) => guid == TestMsiGuid.ToString("B").ToUpperInvariant() && scope == AppRemovalScope.Win32Machine && view == Win32ArchitectureView.Bit64 ? installed : false,
            msiRunner: (args, _) => { installed = false; return (0, "", false); },
            displayNameProbe: (_, _, _) => "Vendor Tool");

        var adapter = new WindowsSystemAdapter(msiRemoval: msiStore, callerIsEngineUser: false);
        var userOp = new UninstallMsiProduct { Product = new(TestMsiGuid.ToString("D")), Scope = MsiRemovalScope.User64 };
        Assert.True(adapter.IsPerUser(userOp));
        Assert.Equal(AdapterOutcome.Failed, adapter.Apply(userOp, MutationPrecondition.Expecting(new StateSnapshot(OperationKind.UninstallMsiProduct, userOp.Product.Value, Vocabulary.Present("msi")))).Outcome);

        var machineOp = new UninstallMsiProduct { Product = new(TestMsiGuid.ToString("D")), Scope = MsiRemovalScope.Machine64 };
        Assert.False(adapter.IsPerUser(machineOp));
        var before = adapter.Detect(machineOp);
        Assert.True(adapter.Apply(machineOp, MutationPrecondition.Expecting(before)).IsOk);
        Assert.True(adapter.Verify(machineOp, before).IsOk);
        Assert.Equal(AdapterOutcome.NotApplicable, adapter.Undo(machineOp, before, MutationPrecondition.Expecting(adapter.Detect(machineOp))).Outcome);
        var dir = Directory.CreateTempSubdirectory("revifox-v2-msi-");
        try
        {
            using var journal = ChangeJournal.Open(new AdminDataDirectory(dir.FullName, enforceAdminAcl: false));
            var row = journal.Plan("b2", 0, "e2", 0, machineOp, Reversibility.NotReversible, []);
            journal.RecordOriginal(row.ChangeId, before);
            journal.Transition(row.ChangeId, ChangeState.Applying);
            journal.Transition(row.ChangeId, ChangeState.Applied);
            journal.Transition(row.ChangeId, ChangeState.Verified);
            Assert.Equal(UndoVerdict.NotReversible, new UndoService(journal, adapter).Undo(row.ChangeId, UndoOptions.Live).Verdict);
        }
        finally { dir.Delete(recursive: true); }
    }

    [Fact]
    public void SetPerAppGpuPreference_preserves_unrelated_properties_and_refuses_other_account()
    {
        const string exe = @"C:\Games\SampleGame\game.exe";
        string? raw = "AutoHDREnable=1;GpuPreference=1;";
        var gpuStore = new WindowsPerAppGpuPreferenceStore(
            callerIsEngineUser: true,
            readRaw: p => p == exe ? raw : null,
            writeRaw: (p, v) => { if (p == exe) raw = v; },
            deleteRaw: p => { if (p == exe) raw = null; });

        var apps = new GpuAppResolver([new("game_1", "game.exe", "Lab Publisher")], _ => exe,
            _ => new ExecutableIdentity("Lab Publisher", "AA11"), () => raw is null ? [] : [exe]);
        var adapter = new WindowsSystemAdapter(callerIsEngineUser: true, perAppGpu: gpuStore, gpuApps: apps);
        var op = Assert.IsType<SetPerAppGpuPreference>(adapter.Bind(new SetPerAppGpuPreference { App = new("game_1"), Preference = GpuPreferenceMode.HighPerformance }));

        var otherUserAdapter = new WindowsSystemAdapter(callerIsEngineUser: false, perAppGpu: gpuStore, gpuApps: apps);
        Assert.True(otherUserAdapter.IsPerUser(op));
        Assert.Null(otherUserAdapter.Find(OperationKind.SetPerAppGpuPreference, op.App.Value));
        Assert.Equal(AdapterOutcome.Failed, otherUserAdapter.Apply(op, MutationPrecondition.Expecting(new StateSnapshot(OperationKind.SetPerAppGpuPreference, op.App.Value, Vocabulary.Absent))).Outcome);
        var before = adapter.Detect(op);
        Assert.True(adapter.Apply(op, MutationPrecondition.Expecting(before)).IsOk);
        Assert.Equal("AutoHDREnable=1;GpuPreference=2;", raw);
        Assert.True(adapter.Verify(op, before).IsOk);

        var applied = adapter.Detect(op);
        Assert.True(adapter.Undo(op, before, MutationPrecondition.Expecting(applied)).IsOk);
        Assert.Equal("AutoHDREnable=1;GpuPreference=1;", raw);
    }
}
