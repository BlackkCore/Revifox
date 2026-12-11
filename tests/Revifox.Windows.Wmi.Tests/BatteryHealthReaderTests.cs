using static Revifox.Windows.Wmi.Tests.FakeWmiQuery;

namespace Revifox.Windows.Wmi.Tests;

public class BatteryHealthReaderTests
{
    private const string Ns = BatteryHealthReader.Namespace;
    private const string Design = BatteryHealthReader.StaticDataClass;
    private const string Full = BatteryHealthReader.FullChargeClass;

    [Fact]
    public void Reads_capacities_and_computes_wear()
    {
        var wmi = new FakeWmiQuery()
            .Rows(Ns, Design, Bag(("DesignedCapacity", 50000u)))
            .Rows(Ns, Full, Bag(("FullChargedCapacity", 40000u)));

        var result = BatteryHealthReader.Read(wmi);

        Assert.Equal(SourceStatus.Ok, result.Status);
        Assert.Equal(50000, result.Data.DesignCapacityMWh);
        Assert.Equal(40000, result.Data.FullChargeCapacityMWh);
        Assert.Equal(20.0, result.Data.WearPercent!.Value, 6);
    }

    [Fact]
    public void Desktop_without_battery_classes_is_not_available()
    {
        var wmi = new FakeWmiQuery().Fail(Ns, Design, WmiFailure.NotAvailable).Fail(Ns, Full, WmiFailure.NotAvailable);
        var result = BatteryHealthReader.Read(wmi);
        Assert.Equal(SourceStatus.NotAvailable, result.Status);
        Assert.Equal(SourceStatus.NotAvailable, result.Data.Status);
        Assert.Null(result.Data.WearPercent);
    }

    [Fact]
    public void Classes_present_but_no_instances_is_not_available()
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Design).Rows(Ns, Full);
        Assert.Equal(SourceStatus.NotAvailable, BatteryHealthReader.Read(wmi).Status);
    }

    [Fact]
    public void Access_denied_maps_without_throwing()
    {
        var wmi = new FakeWmiQuery().Fail(Ns, Design, WmiFailure.AccessDenied).Rows(Ns, Full);
        var result = BatteryHealthReader.Read(wmi);
        Assert.Equal(SourceStatus.AccessDenied, result.Status);
        Assert.Equal(SourceStatus.AccessDenied, result.Data.Status);
    }

    [Theory]
    [InlineData(WmiFailure.ReadError, SourceStatus.ReadError)]
    [InlineData(WmiFailure.NotAvailable, SourceStatus.NotAvailable)]
    public void Failure_kinds_map_to_distinct_statuses(WmiFailure kind, SourceStatus expected)
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Design, Bag(("DesignedCapacity", 50000u))).Fail(Ns, Full, kind);
        var result = BatteryHealthReader.Read(wmi);
        Assert.Equal(expected, result.Status);
        Assert.Equal(expected, result.Data.Status);
    }

    [Fact]
    public void Unclassified_exception_becomes_read_error_instead_of_escaping()
    {
        var wmi = new FakeWmiQuery().Throw(Ns, Design, new InvalidOperationException("boom")).Rows(Ns, Full);
        Assert.Equal(SourceStatus.ReadError, BatteryHealthReader.Read(wmi).Status);
    }

    [Fact]
    public void Requests_exactly_the_two_capacity_properties()
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Design).Rows(Ns, Full);
        BatteryHealthReader.Read(wmi);
        Assert.Collection(wmi.Requested,
            a => { Assert.Equal(Design, a.Class); Assert.Equal(["DesignedCapacity"], a.Properties); },
            b => { Assert.Equal(Full, b.Class); Assert.Equal(["FullChargedCapacity"], b.Properties); });
    }

    [Fact]
    public void Multiple_batteries_are_summed()
    {
        var wmi = new FakeWmiQuery()
            .Rows(Ns, Design, Bag(("DesignedCapacity", 30000u)), Bag(("DesignedCapacity", 20000u)))
            .Rows(Ns, Full, Bag(("FullChargedCapacity", 15000u)), Bag(("FullChargedCapacity", 20000u)));
        var data = BatteryHealthReader.Read(wmi).Data;
        Assert.Equal(50000, data.DesignCapacityMWh);
        Assert.Equal(35000, data.FullChargeCapacityMWh);
        Assert.Equal(30.0, data.WearPercent!.Value, 6);
    }
}
