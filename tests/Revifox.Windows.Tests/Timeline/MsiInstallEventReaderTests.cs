using Revifox.Core;
using static Revifox.Windows.Tests.ScriptedEventSource;

namespace Revifox.Windows.Tests;

public class MsiInstallEventReaderTests
{
    private const string P = "MsiInstaller";

    [Fact]
    public void Read_MapsInstallAndRemoval_WithProductNameOnly()
    {
        var src = Ok(
            Ev(11724, P, "2026-11-12T00:00:00Z", "Product: Old Tool 1.0 -- Removal completed successfully."),
            Ev(11707, P, "2026-11-11T00:00:00Z", "Product: Some Tool (x64) -- Installation completed successfully."));

        var r = MsiInstallEventReader.Read(src);

        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Collection(r.Data,
            a => { Assert.Equal(TimelineEventKind.SoftwareInstalled, a.Kind); Assert.Equal("Some Tool (x64)", a.Title); },
            b => { Assert.Equal(TimelineEventKind.SoftwareRemoved, b.Kind); Assert.Equal("Old Tool 1.0", b.Title); });
    }

    [Fact]
    public void Read_QueriesApplicationLogWithPositionalField()
    {
        var src = Ok();
        MsiInstallEventReader.Read(src);
        var call = Assert.Single(src.Calls);
        Assert.Equal("Application", call.Channel);
        Assert.Contains("MsiInstaller", call.XPath);
        Assert.Equal(["#0"], call.Fields);
        Assert.Equal(2000, call.MaxEvents);
    }

    [Theory]
    [InlineData(null, "Software (name unavailable)")]
    [InlineData("", "Software (name unavailable)")]
    [InlineData("Product: -- Installation completed successfully.", "Software (name unavailable)")]
    [InlineData("Unexpected free text", "Unexpected free text")]
    [InlineData("Product: Name -- With -- dashes -- Installation completed successfully.", "Name -- With -- dashes")]
    public void ProductName_HandlesOddLayouts(string? message, string expected) =>
        Assert.Equal(expected, MsiInstallEventReader.ProductName(message));

    [Fact]
    public void Read_NullField_GivesGenericTitleAndDoesNotThrow()
    {
        var r = MsiInstallEventReader.Read(Ok(Ev(11707, P, "2026-11-11T00:00:00Z", (string?)null), Ev(11707, P, "2026-11-11T01:00:00Z")));
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Data, e => Assert.Equal("Software (name unavailable)", e.Title));
    }

    [Fact]
    public void Read_UnknownEventId_IsIgnored()
    {
        var r = MsiInstallEventReader.Read(Ok(Ev(11708, P, "2026-11-11T00:00:00Z", "Product: X -- Installation failed.")));
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Empty(r.Data);
    }

    [Theory]
    [InlineData(SourceStatus.AccessDenied, SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.LogMissing, SourceStatus.NotAvailable)]
    public void Read_FailedSource_MapsStatus(SourceStatus from, SourceStatus expected)
    {
        var r = MsiInstallEventReader.Read(Status(from));
        Assert.Equal(expected, r.Status);
        Assert.Empty(r.Data);
    }

    [Fact, Trait("Category", "DevPc")]
    public void Read_RealPc_StatusAndInvariants()
    {
        var r = MsiInstallEventReader.Read(new WindowsEventSource());
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Data, e =>
        {
            Assert.Equal(TimeSpan.Zero, e.TimeUtc.Offset);
            Assert.False(string.IsNullOrWhiteSpace(e.Title));
            Assert.Contains(e.Kind, new[] { TimelineEventKind.SoftwareInstalled, TimelineEventKind.SoftwareRemoved });
            Assert.DoesNotContain("Product:", e.Title);
        });
    }
}
