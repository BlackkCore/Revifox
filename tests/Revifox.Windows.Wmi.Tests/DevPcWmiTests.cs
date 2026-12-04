namespace Revifox.Windows.Wmi.Tests;

/// <summary>Read-only probes of this PC as a standard user (gate: reliability counters need admin; this desktop has no battery).</summary>
public class DevPcWmiTests
{
    [Fact, Trait("Category", "DevPc")]
    public void Storage_lists_disks_with_explicit_reliability_status()
    {
        var result = StorageHealthReader.Read(new WmiQuery());

        Assert.Equal(SourceStatus.Ok, result.Status);
        Assert.NotEmpty(result.Data);
        var elevated = new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent())
            .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        Assert.All(result.Data, d =>
        {
            Assert.StartsWith("disk", d.Id);
            Assert.True(d.SizeBytes > 0);
            Assert.NotEqual(StorageMediaType.Unknown, d.Media);
            // Standard user: AccessDenied expected; Ok when run elevated. NotAvailable would also be explicit.
            Assert.True(Enum.IsDefined(d.ReliabilityStatus));
            if (!elevated) Assert.Equal(SourceStatus.AccessDenied, d.ReliabilityStatus); // gate: unreadable without admin
            if (d.ReliabilityStatus != SourceStatus.Ok)
            {
                Assert.Null(d.WearPercentUsed);
                Assert.Null(d.TemperatureC);
                Assert.Null(d.ReadErrorsTotal);
            }
        });
    }

    [Fact, Trait("Category", "DevPc")]
    public void Battery_is_not_available_on_this_desktop_or_ok()
    {
        var result = BatteryHealthReader.Read(new WmiQuery());

        Assert.True(result.Status is SourceStatus.NotAvailable or SourceStatus.Ok, $"status was {result.Status}");
        Assert.Equal(result.Status, result.Data.Status);
    }
}
