using Revifox.Catalog;
using Revifox.CatalogView;
using Revifox.Core;

namespace Revifox.Engine.Tests;

/// <summary>Every released Windows 11 version, x64 and ARM64: the app must read its version and judge the shipped fixes. An x64 version no fix lists offers them only behind a warning; ARM64 offers none.</summary>
public class WindowsVersionMatrixTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 2, 12, 0, 0, TimeSpan.Zero);

    private static IReadOnlyList<CatalogEntry> Shipped() =>
        [.. Directory.EnumerateFiles(ShippedCatalog.Locate(AppContext.BaseDirectory)!, "*.json").SelectMany(f => CatalogJson.Deserialize(File.ReadAllText(f)).Entries)];

    [Theory]
    [InlineData(22000, "21H2", false)]
    [InlineData(22621, "22H2", false)]
    [InlineData(22631, "23H2", false)]
    [InlineData(26100, "24H2", true)]
    [InlineData(26200, "25H2", true)]
    [InlineData(28000, "26H1", false)]
    [InlineData(26300, "26H2", true)]
    public void Outside_their_listed_versions_shipped_fixes_need_a_warning_and_never_open_on_Arm64(int build, string display, bool listed)
    {
        var entries = Shipped();
        Assert.NotEmpty(entries);
        foreach (var arch in new[] { "X64", "Arm64" })
        {
            var os = new OsInfo(build, 1, display, "Enterprise", arch, 60, false, false);
            Assert.Equal("11-" + display, os.FeatureVersion);
            var pc = PcFacts.From(os, ManagedPcState.Unmanaged);
            var labels = entries.Select(e => EntryAvailabilityRules.Evaluate(e, pc, Now)).ToList();

            if (listed && arch == "X64") continue; // test records and servicing dates decide the label here
            Assert.DoesNotContain(labels, l => l.Available);
            var open = labels.Where(l => l.CanApply).ToList();
            if (arch == "Arm64") Assert.Empty(open);
            else
            {
                // 26H1 has no known servicing end date, so it is only "not tested"; 21H2 to 23H2 are also past support.
                var expected = build >= 28000 ? AvailabilityKind.AvailableUntested : AvailabilityKind.AvailableUntestedOutOfSupport;
                Assert.NotEmpty(open);
                Assert.All(open, l => Assert.Equal(expected, l.Kind));
            }
            Assert.All(entries, e => Assert.NotNull(ValidationGate.CompatibilityProblem(e, os.FeatureVersion, WindowsEdition.Enterprise, ValidationGate.ArchitectureOf(arch))));
        }
    }

    [Fact]
    public void The_matrix_is_not_vacuous_24H2_x64_Enterprise_still_has_available_fixes()
    {
        var pc = PcFacts.From(new OsInfo(26100, 1, "24H2", "Enterprise", "X64", 60, false, false), ManagedPcState.Unmanaged);
        Assert.Contains(Shipped(), e => EntryAvailabilityRules.Evaluate(e, pc, Now).Available);
    }
}
