using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

/// <summary>
/// Validation counts per edition. For a fix that cannot be fully undone, a real run outside its record, tested range or Microsoft's servicing is
/// diagnosis-only; a reversible one follows <see cref="UntestedApplyTests"/> instead.
/// </summary>
public class EditionGateAndServicingTests
{
    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static readonly DateTimeOffset Today = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    /// <summary>An entry whose 24H2 record is DevPcValidated for Enterprise only (the shape of the shipped promoted set).</summary>
    private static CatalogEntry Enterprise24H2(string fv = "11-24H2") => EntryFx.NotFullyReversible(EntryFx.Startup()) with
    {
        Compatibility = new Compatibility
        {
            FeatureVersions = [fv],
            Editions = [WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Enterprise, WindowsEdition.Education],
            Architectures = [CpuArchitecture.X64],
        },
        TestedOn = [new TestedBuild { FeatureVersion = fv, Build = 26100 }],
        Validation = [new ValidationRecord { FeatureVersion = fv, Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Enterprise] }],
    };

    private static PcProfile Pc(WindowsEdition? edition) => EntryFx.Pc with { Edition = edition };

    private static ExecutionReport Run(CatalogEntry entry, string fv, WindowsEdition? edition, bool real, DateTimeOffset now, out FakeSystemAdapter world)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        world = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        return EntryFx.Executor(j, world, clock: new FixedClock(now)).Execute("b1", [entry], new ExecutionOptions { FeatureVersion = fv, Pc = Pc(edition), DryRun = !real, ExplicitOptIn = real, ApprovedEntryIds = new HashSet<string> { entry.Id } });
    }

    [Fact]
    public void Gate_opens_on_24H2_for_Enterprise_only_and_refuses_other_or_unknown_editions()
    {
        var e = Enterprise24H2();
        Assert.True(ExecutionGate.Evaluate(e, "11-24H2", WindowsEdition.Enterprise, explicitOptIn: true).MayLeaveDryRun);
        foreach (var other in new WindowsEdition?[] { WindowsEdition.Pro, WindowsEdition.Home, WindowsEdition.Education, null, (WindowsEdition)42 })
        {
            Assert.Equal(ValidationStatus.FakeTested, ExecutionGate.StatusFor(e, "11-24H2", other));
            Assert.False(ExecutionGate.Evaluate(e, "11-24H2", other, explicitOptIn: true).MayLeaveDryRun);
        }
        // a record below DevPc keeps its meaning whatever the edition
        var fake = e with { Validation = [new ValidationRecord { FeatureVersion = "11-24H2", Status = ValidationStatus.Draft }] };
        Assert.Equal(ValidationStatus.Draft, ExecutionGate.StatusFor(fake, "11-24H2", WindowsEdition.Enterprise));
    }

    [Fact]
    public void A_real_run_on_24H2_executes_for_Enterprise_and_is_refused_for_Pro()
    {
        var ent = Run(Enterprise24H2(), "11-24H2", WindowsEdition.Enterprise, real: true, Today, out var w1);
        Assert.Equal(EntryDisposition.Executed, Assert.Single(ent.Entries).Disposition);
        Assert.Equal("enabled:Disabled", w1.ValueOf(Ops.Startup()));

        // Pro is past 24H2 Home/Pro servicing today; on a date it was still serviced the edition gate alone refuses it.
        var pro = Run(Enterprise24H2(), "11-24H2", WindowsEdition.Pro, real: true, new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero), out var w2);
        var refused = Assert.Single(pro.Entries);
        Assert.Equal(EntryDisposition.Refused, refused.Disposition);
        Assert.Contains("FakeTested", refused.Reason);
        Assert.Equal(0, w2.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Edition_lists_are_snapshotted_at_plan_time()
    {
        var editions = new List<WindowsEdition> { WindowsEdition.Enterprise };
        var e = Enterprise24H2() with { Validation = [new ValidationRecord { FeatureVersion = "11-24H2", Status = ValidationStatus.DevPcValidated, Editions = editions }] };
        var snap = EngineAuthorization.SnapshotEntry(e);
        editions.Add(WindowsEdition.Pro);
        Assert.Equal(ValidationStatus.FakeTested, ExecutionGate.StatusFor(snap, "11-24H2", WindowsEdition.Pro));
    }

    [Theory]
    [InlineData(WindowsEdition.Home)]
    [InlineData(WindowsEdition.Pro)]
    public void A_real_run_on_unserviced_24H2_Home_Pro_is_diagnosis_only_while_dry_run_still_plans(WindowsEdition edition)
    {
        var entry = Enterprise24H2() with
        {
            Validation = [new ValidationRecord { FeatureVersion = "11-24H2", Status = ValidationStatus.DevPcValidated, Editions = [edition] }],
        };
        // last serviced day: the gate (not servicing) decides, and it opens
        Assert.Equal(EntryDisposition.Executed, Assert.Single(Run(entry, "11-24H2", edition, true, new DateTimeOffset(2026, 10, 13, 23, 0, 0, TimeSpan.Zero), out _).Entries).Disposition);

        var real = Run(entry, "11-24H2", edition, real: true, new DateTimeOffset(2026, 10, 14, 0, 0, 0, TimeSpan.Zero), out var w);
        var r = Assert.Single(real.Entries);
        Assert.Equal(EntryDisposition.Refused, r.Disposition);
        Assert.True(r.DiagnosisOnly);
        Assert.Contains("this Windows version is no longer updated by Microsoft", r.Reason);
        Assert.Equal(0, w.CallCount(AdapterCall.Apply));

        var dry = Run(entry, "11-24H2", edition, real: false, Today, out _);
        Assert.Equal(EntryDisposition.Planned, Assert.Single(dry.Entries).Disposition);
    }

    [Fact]
    public void A_real_run_on_a_version_missing_from_the_servicing_table_or_an_unknown_edition_is_diagnosis_only()
    {
        // 27H2 is not in the table: refused even though the entry is validated for it and the PC's edition.
        var e27 = EntryFx.NotFullyReversible(EntryFx.Startup()) with
        {
            Compatibility = new Compatibility { FeatureVersions = ["11-27H2"], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            TestedOn = [new TestedBuild { FeatureVersion = "11-27H2", Build = 29000 }],
            Validation = [new ValidationRecord { FeatureVersion = "11-27H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Pro] }],
        };
        var r = Assert.Single(Run(e27, "11-27H2", WindowsEdition.Pro, real: true, Today, out var w).Entries);
        Assert.Equal(EntryDisposition.Refused, r.Disposition);
        Assert.True(r.DiagnosisOnly);
        Assert.Equal(0, w.CallCount(AdapterCall.Apply));

        var unknown = Assert.Single(Run(EntryFx.Startup(), EntryFx.Fv, null, real: true, Today, out _).Entries);
        Assert.Equal(EntryDisposition.Refused, unknown.Disposition);
        Assert.True(unknown.DiagnosisOnly);
    }

    [Fact]
    public void Serviced_26H2_real_run_is_unaffected_by_the_servicing_table()
    {
        var r = Assert.Single(Run(EntryFx.Startup(), EntryFx.Fv, WindowsEdition.Pro, real: true, new DateTimeOffset(2040, 1, 1, 0, 0, 0, TimeSpan.Zero), out _).Entries);
        Assert.Equal(EntryDisposition.Executed, r.Disposition);
    }

    [Fact]
    public void An_unofficial_x64_26H1_install_is_diagnosis_only_because_26H1_is_not_in_compatibility()
    {
        // Microsoft ships 26H1 for Arm only; an x64 PC that reports DisplayVersion 26H1 derives "11-26H1", which no entry lists.
        var shipped = EntryFx.NotFullyReversible(EntryFx.Startup()) with
        {
            Compatibility = new Compatibility
            {
                FeatureVersions = ["11-24H2", "11-25H2", "11-26H2"],
                Editions = [WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Enterprise, WindowsEdition.Education],
                Architectures = [CpuArchitecture.X64],
            },
        };
        // dry-run, so the compatibility refusal is what is proven (a real run would hit the servicing refusal first)
        var r = Assert.Single(Run(shipped, "11-26H1", WindowsEdition.Pro, real: false, Today, out var w).Entries);
        Assert.Equal(EntryDisposition.Refused, r.Disposition);
        Assert.True(r.DiagnosisOnly);
        Assert.Contains("11-26H1 is not a listed feature version", r.Reason);
        Assert.Equal(0, w.CallCount(AdapterCall.Apply));
    }
}
