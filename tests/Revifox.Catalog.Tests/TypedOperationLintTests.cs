using Revifox.Core;

namespace Revifox.Catalog.Tests;

public sealed class TypedOperationLintTests
{
    private static SetWindowsOptionalFeature Feature(string name, EnabledState state) => new() { Feature = Fx.Id(name), State = state };
    private static SetPerAppGpuPreference Gpu(string app, GpuPreferenceMode mode) => new() { App = Fx.Id(app), Preference = mode };

    private static CatalogEntry Pair(Operation apply, Operation undo) => Fx.Entry("typed-entry") with
    {
        Tier = Tier.NeedsOk,
        TargetPublisher = TargetPublisher.Microsoft,
        Operations = [apply, undo], Detect = [apply], Apply = [apply], Verify = [apply], Undo = [undo],
    };

    private static CatalogEntry FeaturePair(string name = "TelnetClient") => Pair(Feature(name, EnabledState.Disabled), Feature(name, EnabledState.Enabled));
    private static CatalogEntry GpuPair(string app = "lab_app") => Pair(Gpu(app, GpuPreferenceMode.HighPerformance), Gpu(app, GpuPreferenceMode.SystemDefault));

    private static IEnumerable<string> Errors(CatalogEntry e) => Fx.LintOne(e).Where(f => f.Severity == LintSeverity.Error).Select(f => f.Code);

    [Fact]
    public void Feature_and_gpu_entries_always_need_the_users_ok()
    {
        foreach (var entry in new[] { FeaturePair(), GpuPair() })
        {
            Assert.Empty(Errors(entry));
            Assert.Contains("CAT-TIER-CONSENT", Errors(entry with { Tier = Tier.Safe, TargetPublisher = TargetPublisher.ThirdParty }));
        }
    }

    [Fact]
    public void A_feature_change_is_the_only_operation_of_its_entry()
    {
        Operation[] apply = [Feature("TelnetClient", EnabledState.Disabled), Feature("TFTP", EnabledState.Disabled)];
        Operation[] undo = [Feature("TelnetClient", EnabledState.Enabled), Feature("TFTP", EnabledState.Enabled)];
        var two = FeaturePair() with { Operations = [.. apply, .. undo], Detect = apply, Apply = apply, Verify = apply, Undo = undo };
        Assert.Contains("CAT-FEATURE-SOLE-OPERATION", Errors(two));
    }

    [Fact]
    public void Smb1_is_never_enabled_so_disabling_it_is_declared_not_reversible()
    {
        Assert.Contains("CAT-FEATURE-SMB1", Errors(FeaturePair("SMB1Protocol")));
        var oneWay = FeaturePair("SMB1Protocol") with { Reversibility = Reversibility.NotReversible, Undo = null, Operations = [Feature("SMB1Protocol", EnabledState.Disabled)] };
        Assert.Empty(Errors(oneWay));
    }

    [Fact]
    public void Only_the_engine_may_name_a_bound_gpu_target()
    {
        const string bound = "gpu-lab_app-0123456789ab";
        Assert.Contains("CAT-TARGET-PLACEHOLDER-MISPLACED", Errors(GpuPair(bound)));
        Assert.DoesNotContain(CatalogLinter.Lint(Fx.Cat(GpuPair(bound)), engineBoundStartupTargets: new HashSet<string> { bound }),
            f => f.Severity == LintSeverity.Error);
    }

    [Fact]
    public void Unvalidated_typed_operations_are_not_open_by_acceptance()
    {
        var dns = Pair(new SetNetworkDns { Interface = Fx.Id("11111111-2222-3333-4444-555555555555"), Preset = NetworkDnsPreset.Quad9 },
            new SetNetworkDns { Interface = Fx.Id("11111111-2222-3333-4444-555555555555"), Preset = NetworkDnsPreset.Dhcp });
        foreach (var entry in new[] { FeaturePair(), GpuPair(), dns })
            Assert.False(ValidationGate.OpenByAcceptance(entry, "11-25H2", WindowsEdition.Pro, CpuArchitecture.X64));
    }
}
