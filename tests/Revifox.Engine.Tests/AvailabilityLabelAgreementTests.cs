using Revifox.Catalog;
using Revifox.CatalogView;
using Revifox.Core;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

/// <summary>The app shows "available on this PC" from the read-only catalog view; it must never promise what the engine's gate would refuse (and vice versa).</summary>
public class AvailabilityLabelAgreementTests
{
    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static CatalogEntry Entry() => EntryFx.Startup() with
    {
        Compatibility = new Compatibility
        {
            FeatureVersions = ["11-24H2", "11-25H2", "11-26H2"],
            Editions = [WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Enterprise, WindowsEdition.Education],
            Architectures = [CpuArchitecture.X64],
        },
        TestedOn = [new TestedBuild { FeatureVersion = "11-24H2", Build = 26100 }],
        Validation = [new ValidationRecord { FeatureVersion = "11-24H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Enterprise] }],
    };

    [Theory]
    [InlineData("11-24H2", "Enterprise", "2026-12-02")]   // validated, serviced: available
    [InlineData("11-24H2", "EnterpriseN", "2026-12-02")]
    [InlineData("11-24H2", "Education", "2026-12-02")]    // not validated for this edition
    [InlineData("11-24H2", "Professional", "2026-12-02")] // not validated and Home/Pro 24H2 is out of servicing
    [InlineData("11-24H2", "Core", "2026-12-02")]
    [InlineData("11-24H2", "Enterprise", "2027-11-01")]   // validated but past Enterprise 24H2 servicing
    [InlineData("11-25H2", "Enterprise", "2026-12-02")]   // no record for 25H2
    [InlineData("11-26H2", "Enterprise", "2026-12-02")]
    [InlineData("11-24H2", "EnterpriseS", "2026-12-02")]  // LTSC: unknown edition
    [InlineData("10-22H2", "Enterprise", "2026-12-02")]   // not a catalog version
    public void Label_is_available_exactly_when_a_real_run_executes(string featureVersion, string editionId, string date)
    {
        var now = DateTimeOffset.Parse(date + "T12:00:00Z");
        var edition = ValidationGate.EditionOf(editionId);
        var label = EntryAvailabilityRules.Evaluate(Entry(), new PcFacts(featureVersion, editionId, "X64", ManagedPcState.Unmanaged), now);

        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var world = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var report = EntryFx.Executor(j, world, clock: new FixedClock(now)).Execute("b1", [Entry()],
            new ExecutionOptions { FeatureVersion = featureVersion, Pc = EntryFx.Pc with { Edition = edition }, DryRun = false, ExplicitOptIn = true });

        Assert.Equal(report.Entries.Single().Disposition == EntryDisposition.Executed, label.Available);
    }

    [Theory]
    [InlineData(ManagedPcState.Unmanaged, true)]
    [InlineData(ManagedPcState.PossiblyManaged, true)]
    [InlineData(ManagedPcState.Managed, true)]
    [InlineData(null, false)] // never assessed / reader failed
    public void Managed_or_unassessed_PCs_are_not_available_and_the_engine_agrees(ManagedPcState? state, bool assessed)
    {
        var now = DateTimeOffset.Parse("2026-12-02T12:00:00Z");
        var label = EntryAvailabilityRules.Evaluate(Entry(), new PcFacts("11-24H2", "Enterprise", "X64", state), now);

        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var world = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var pc = EntryFx.Pc with { Edition = WindowsEdition.Enterprise, Managed = assessed ? new ManagedPcAssessment(state!.Value, []) : null };
        var report = EntryFx.Executor(j, world, clock: new FixedClock(now)).Execute("b1", [Entry()],
            new ExecutionOptions { FeatureVersion = "11-24H2", Pc = pc, DryRun = false, ExplicitOptIn = true });

        Assert.Equal(state == ManagedPcState.Unmanaged, label.Available);
        Assert.Equal(report.Entries.Single().Disposition == EntryDisposition.Executed, label.Available);
    }

    [Fact]
    public void Unknown_pc_facts_are_never_available()
    {
        Assert.False(EntryAvailabilityRules.Evaluate(Entry(), PcFacts.Unknown, DateTimeOffset.UtcNow).Available);
    }
}
