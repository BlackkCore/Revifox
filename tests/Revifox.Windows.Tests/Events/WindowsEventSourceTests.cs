using System.Security.Principal;
using Revifox.Core;


namespace Revifox.Windows.Tests;

public class WindowsEventSourceTests
{
    private const string KernelBoot27 = "*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and EventID=27]]";

    private static EventQueryResult QueryBoot27() =>
        new WindowsEventSource().Query("System", KernelBoot27, ["BootType"], 10);

    private static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    [Fact, Trait("Category", "DevPc")]
    public void Query_KernelBoot27_ReturnsBootTypeField()
    {
        var r = QueryBoot27();
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Events, e => Assert.True(int.TryParse(e.Values[0], out _)));
    }

    [Fact, Trait("Category", "DevPc")]
    public void Query_TimeCreated_IsUtc()
    {
        var r = QueryBoot27();
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Events, e => Assert.Equal(TimeSpan.Zero, e.TimeCreatedUtc.Offset));
    }

    [Fact, Trait("Category", "DevPc")]
    public void Query_MaxEvents_StopsReading()
    {
        var r = new WindowsEventSource().Query("System", KernelBoot27, ["BootType"], 1);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.True(r.Events.Count <= 1);
    }

    [Fact, Trait("Category", "DevPc")]
    public void Query_MissingField_ReturnsNullValue()
    {
        var r = new WindowsEventSource().Query("System", KernelBoot27, ["BootType", "NoSuchField"], 1);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Events, e =>
        {
            Assert.Equal(2, e.Values.Count);
            Assert.NotNull(e.Values[0]);
            Assert.Null(e.Values[1]);
        });
    }

    [Fact, Trait("Category", "DevPc")]
    public void Query_DiagnosticsPerformance_AsStandardUser_ReturnsAccessDenied()
    {
        Assert.SkipWhen(IsElevated(), "Only meaningful as a standard user");
        var r = new WindowsEventSource().Query("Microsoft-Windows-Diagnostics-Performance/Operational", "*[System[EventID=100]]", ["BootTime"], 10);
        Assert.Equal(SourceStatus.AccessDenied, r.Status);
        Assert.Empty(r.Events);
    }

    [Fact, Trait("Category", "DevPc")]
    public void Query_MissingChannel_ReturnsLogMissing()
    {
        var r = new WindowsEventSource().Query("Revifox-Nonexistent/Log", "*", ["X"], 10);
        Assert.Equal(SourceStatus.LogMissing, r.Status);
        Assert.Empty(r.Events);
    }

    [Theory]
    [InlineData("#0", 0)]
    [InlineData("#12", 12)]
    public void TryParsePositional_ParsesIndex(string spec, int expected)
    {
        Assert.True(WindowsEventSource.TryParsePositional(spec, out var i));
        Assert.Equal(expected, i);
    }

    [Theory]
    [InlineData("BootType")]
    [InlineData("#")]
    [InlineData("#x")]
    [InlineData("#-1")]
    public void TryParsePositional_NamesAndGarbage_AreNotPositional(string spec) =>
        Assert.False(WindowsEventSource.TryParsePositional(spec, out _));

    private const string Msi11707 = "*[System[Provider[@Name='MsiInstaller'] and EventID=11707]]";

    [Fact, Trait("Category", "DevPc")]
    public void Query_PositionalField_ReadsUnnamedData()
    {
        var r = new WindowsEventSource().Query("Application", Msi11707, ["#0", "#99"], 1);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Events, e =>
        {
            Assert.Contains("Installation completed successfully", e.Values[0]);
            Assert.Null(e.Values[1]);
        });
    }

    [Fact, Trait("Category", "DevPc")]
    public void Query_PositionalField_ReadsUserDataPayload()
    {
        var r = new WindowsEventSource().Query("System", "*[System[Provider[@Name='Microsoft-Windows-UserPnp'] and EventID=20003]]", ["#0", "#5", "#99"], 1);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Events, e =>
        {
            Assert.False(string.IsNullOrEmpty(e.Values[0]));
            Assert.True(int.TryParse(e.Values[1], out _));
            Assert.Null(e.Values[2]);
        });
    }

    [Fact, Trait("Category", "DevPc")]
    public void Query_MixedNamedAndPositional_KeepsOrder()
    {
        var r = new WindowsEventSource().Query("System", "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and EventID=19]]", ["updateTitle", "#2", "updateGuid"], 1);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Events, e =>
        {
            Assert.False(string.IsNullOrEmpty(e.Values[0]));
            Assert.True(int.TryParse(e.Values[1], out _)); // updateRevisionNumber is the third value
            Assert.True(Guid.TryParse(e.Values[2], out _));
        });
    }
}
