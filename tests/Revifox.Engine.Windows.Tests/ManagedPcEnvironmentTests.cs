using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Windows.Tests;

namespace Revifox.Engine.Windows.Tests;

public sealed class ManagedPcEnvironmentTests
{
    private const RegistryHive H = RegistryHive.LocalMachine;
    private const RegistryView V = RegistryView.Registry64;

    /// <summary>The reported PC: Windows 11 Pro 26H1 build 28000.3620, nothing joined, one "Setup Authority" enrollment record.</summary>
    private static FakeRegistryReader ReportedPc()
    {
        const string current = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        const string record = @"SOFTWARE\Microsoft\Enrollments\setup";
        return new FakeRegistryReader()
            .SetValue(H, V, current, "CurrentBuildNumber", "28000").SetValue(H, V, current, "UBR", 3620)
            .SetValue(H, V, current, "DisplayVersion", "26H1").SetValue(H, V, current, "EditionID", "Professional")
            .SetValue(H, V, record, "ProviderID", "Setup Authority").SetValue(H, V, record, "EnrollmentType", 33).SetValue(H, V, record, "EnrollmentState", 1);
    }

    [Fact]
    public void The_reported_PC_is_unmanaged_in_the_engine_and_still_gets_the_untested_version_warning()
    {
        var env = WindowsPcEnvironment.Read(ReportedPc(), () => ReaderResult<bool>.Ok(false), () => ReaderResult<bool>.Ok(false));

        Assert.Equal(ManagedPcState.Unmanaged, env.Profile.Managed!.State);
        Assert.Equal("11-26H1", env.FeatureVersion);
        var entry = WindowsEngineFactory.LoadCatalogEntries(Path.Combine(TestCatalog.RepoRoot(), "catalog", "entries")).Single(e => e.Id == "enable-usb-selective-suspend-dc");
        Assert.True(ValidationGate.OpenByAcceptance(entry, env.FeatureVersion, env.Profile.Edition, env.Profile.Architecture)); // open once accepted
        var warning = ValidationGate.WarningFor(entry, env.FeatureVersion, env.Profile.Edition, DateTimeOffset.UtcNow);
        Assert.True(warning.Untested);
        Assert.False(warning.OutOfSupport);
    }

    [Fact]
    public void App_engine_and_command_line_ask_Windows_the_same_questions()
    {
        // Every live read goes through ManagedPcReader.ReadThisPc; only the engine probe passes its own injectable checks.
        var readers = Directory.EnumerateFiles(Path.Combine(TestCatalog.RepoRoot(), "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") && File.ReadAllText(f).Contains("ManagedPcReader.Read(", StringComparison.Ordinal))
            .Select(Path.GetFileName);
        Assert.Equal(["WindowsSystemProbes.cs"], readers);
    }

    [Fact]
    public void The_engine_stays_blocked_when_the_Windows_check_is_unavailable()
    {
        var env = WindowsPcEnvironment.Read(ReportedPc(), () => ReaderResult<bool>.Ok(false), () => ReaderResult<bool>.NotAvailable());
        Assert.NotEqual(ManagedPcState.Unmanaged, env.Profile.Managed!.State);
    }
}
