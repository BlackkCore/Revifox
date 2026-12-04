using System.Text.RegularExpressions;
using static Revifox.Catalog.Tests.Fx;

namespace Revifox.Catalog.Tests;

/// <summary>Fix round 2 (scoped re-review): undo may not turn attack-surface targets on, verify/detect cover apply, tier-aware power ranges, per-kind allow-lists, stacked combining marks.</summary>
public class Round2Tests
{
    private static bool Err(IEnumerable<LintFinding> f, string code) => Has(f, code, LintSeverity.Error);

    // ---- N1: undo must not enable attack-surface targets ----

    [Theory]
    [InlineData("sshd")]
    [InlineData("TermService")]
    [InlineData("RemoteRegistry")]
    [InlineData("WinRM")]
    [InlineData("SSDPSRV")]
    [InlineData("upnphost")]
    public void Attack_surface_service_may_not_be_turned_on_by_apply_or_by_undo(string service)
    {
        foreach (var start in new[] { ServiceStartType.Manual, ServiceStartType.Automatic, ServiceStartType.AutomaticDelayed })
            Assert.True(Err(LintOne(SvcEntry(service, start, ServiceStartType.Disabled)), "CAT-ATTACK-SURFACE-ENABLE"), $"apply {service} {start}");
        foreach (var undo in new[] { ServiceStartType.Automatic, ServiceStartType.AutomaticDelayed })
            Assert.True(Err(LintOne(SvcEntry(service, ServiceStartType.Disabled, undo)), "CAT-ATTACK-SURFACE-ENABLE"), $"undo {service} {undo}");
        // restoring the demand-start default after a hardening is still allowed
        Assert.False(Has(LintOne(SvcEntry(service, ServiceStartType.Disabled, ServiceStartType.Manual)), "CAT-ATTACK-SURFACE-ENABLE"));
    }

    [Theory]
    [InlineData("sshd")]
    [InlineData("WinRM-Listener")]
    public void Undo_may_not_enable_an_attack_surface_startup_entry_or_task(string id)
    {
        var startup = Entry() with { Operations = [Startup(id), Startup(id, EnabledState.Enabled)], Detect = [Startup(id)], Apply = [Startup(id)], Verify = [Startup(id)], Undo = [Startup(id, EnabledState.Enabled)] };
        Assert.True(Err(LintOne(startup), "CAT-ATTACK-SURFACE-ENABLE"));
        DisableScheduledTask T(EnabledState s) => new() { Task = Id(id), State = s };
        var task = startup with { Operations = [T(EnabledState.Disabled), T(EnabledState.Enabled)], Detect = [T(EnabledState.Disabled)], Apply = [T(EnabledState.Disabled)], Verify = [T(EnabledState.Disabled)], Undo = [T(EnabledState.Enabled)] };
        Assert.True(Err(LintOne(task), "CAT-ATTACK-SURFACE-ENABLE"));
        Assert.False(Has(LintOne(Entry()), "CAT-ATTACK-SURFACE-ENABLE"));
    }

    // ---- N6: verify and detect must cover every apply target ----

    [Fact]
    public void Verify_and_detect_must_cover_the_same_targets_as_apply()
    {
        var a = Startup("foo-a"); var b = Startup("foo-b");
        var ua = Startup("foo-a", EnabledState.Enabled); var ub = Startup("foo-b", EnabledState.Enabled);
        var full = Entry() with { Operations = [a, b, ua, ub], Detect = [a, b], Apply = [a, b], Verify = [a, b], Undo = [ua, ub] };
        Assert.Empty(LintOne(full));
        Assert.True(Err(LintOne(full with { Verify = [a] }), "CAT-STEP-INCOMPLETE"));
        Assert.True(Err(LintOne(full with { Detect = [b] }), "CAT-STEP-INCOMPLETE"));
        Assert.False(Err(LintOne(full with { Verify = [] }), "CAT-STEP-INCOMPLETE")); // empty verify is the existing warning
    }

    // ---- N4: tier-aware power ranges ----

    private static CatalogEntry PowerEntry(PowerSettingKey key, uint value, uint undo, Tier tier)
    {
        SetPowerSetting P(uint v) => new() { Setting = key, Source = PowerSource.Ac, Value = v };
        return Entry("power-entry") with { Tier = tier, Operations = [P(value), P(undo)], Detect = [P(value)], Apply = [P(value)], Verify = [P(value)], Undo = [P(undo)] };
    }

    [Theory]
    [InlineData(PowerSettingKey.ProcessorMaxState, 79u, 80u, 100u)]
    [InlineData(PowerSettingKey.ProcessorMinState, 51u, 0u, 50u)]
    [InlineData(PowerSettingKey.DisplayTimeoutSeconds, 59u, 60u, 86_400u)]
    [InlineData(PowerSettingKey.DisplayTimeoutSeconds, 0u, 60u, 86_400u)]
    [InlineData(PowerSettingKey.SleepTimeoutSeconds, 0u, 300u, 86_400u)]
    [InlineData(PowerSettingKey.SleepTimeoutSeconds, 299u, 300u, 86_400u)]
    public void Safe_tier_uses_tighter_power_ranges_than_needs_ok(PowerSettingKey key, uint tooRisky, uint safeMin, uint safeMax)
    {
        var undo = key == PowerSettingKey.ProcessorMaxState ? 100u : 70u;
        Assert.True(Err(LintOne(PowerEntry(key, tooRisky, undo, Tier.Safe)), "CAT-VALUE-OUT-OF-SAFE-RANGE"), $"{key} {tooRisky}");
        // the same value is acceptable when the user is asked (undo values are never limited by the Safe range)
        Assert.False(Has(LintOne(PowerEntry(key, tooRisky, undo, Tier.NeedsOk)), "CAT-VALUE-OUT-OF-SAFE-RANGE"), $"{key} {tooRisky} at NeedsOk");
        Assert.False(CatalogLinter.HasErrors(LintOne(PowerEntry(key, tooRisky, undo, Tier.NeedsOk)) ), $"{key} {tooRisky} at NeedsOk");
        Assert.Equal(safeMin, EngineSettings.SafePowerRange(key).Min);
        Assert.Equal(safeMax, EngineSettings.SafePowerRange(key).Max);
        Assert.False(Has(LintOne(PowerEntry(key, safeMin, safeMin == 0 ? 1u : 0u, Tier.Safe)), "CAT-VALUE-OUT-OF-SAFE-RANGE"));
    }

    [Fact]
    public void Safe_power_ranges_are_inside_the_general_ranges()
    {
        foreach (var key in Enum.GetValues<PowerSettingKey>())
        {
            var (s, g) = (EngineSettings.SafePowerRange(key), EngineSettings.PowerRange(key));
            Assert.True(s.Min >= g.Min && s.Max <= g.Max, key.ToString());
        }
    }

    // ---- N6: allow-list per id kind ----

    [Fact]
    public void Allow_lists_are_per_id_kind_and_exclude_obsolete_updaters()
    {
        // M3: Google/Adobe updater services and tasks are no longer allow-listed for Tier.Safe.
        Assert.Empty(TargetPolicy.KnownThirdPartySafeServices);
        Assert.Empty(TargetPolicy.KnownThirdPartySafeTasks);
        Assert.True(Err(LintOne(SvcEntry("gupdate", ServiceStartType.Manual, ServiceStartType.Automatic, Tier.Safe)), "CAT-TIER-NOT-ALLOWLISTED"));
        Assert.True(Err(LintOne(SvcEntry("AdobeARMservice", ServiceStartType.Manual, ServiceStartType.Automatic, Tier.Safe)), "CAT-TIER-NOT-ALLOWLISTED"));
        DisableScheduledTask T(string id, EnabledState s) => new() { Task = Id(id), State = s };
        CatalogEntry TaskEntry(string id) => Entry() with { Operations = [T(id, EnabledState.Disabled), T(id, EnabledState.Enabled)], Detect = [T(id, EnabledState.Disabled)], Apply = [T(id, EnabledState.Disabled)], Verify = [T(id, EnabledState.Disabled)], Undo = [T(id, EnabledState.Enabled)] };
        Assert.True(Err(LintOne(TaskEntry("GoogleUpdateTaskMachineCore")), "CAT-TIER-NOT-ALLOWLISTED"));
        Assert.Empty(TargetPolicy.KnownThirdPartySafeServices.Intersect(TargetPolicy.KnownThirdPartySafeTasks, StringComparer.OrdinalIgnoreCase));
    }

    // ---- N5: stacked combining marks ----

    [Fact]
    public void More_than_three_consecutive_combining_marks_are_rejected_by_linter_and_schema_alike()
    {
        var pattern = new Regex(SchemaTests.Schema["$defs"]!["plainText"]!["pattern"]!.GetValue<string>(), RegexOptions.CultureInvariant);
        for (var n = 0; n <= 6; n++)
        {
            var text = "a" + new string((char)0x0301, n) + "b";
            var linterAllows = !Has(LintOne(Entry() with { Explanation = text }), "CAT-TEXT-MARKUP");
            Assert.Equal(n <= 3, linterAllows);
            Assert.Equal(n <= 3, pattern.IsMatch(text));
        }
        // marks separated by a base character are fine
        Assert.False(Has(LintOne(Entry() with { Explanation = "a" + new string((char)0x0301, 3) + "b" + new string((char)0x0301, 3) }), "CAT-TEXT-MARKUP"));
    }
}
