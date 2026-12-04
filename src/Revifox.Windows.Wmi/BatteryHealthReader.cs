namespace Revifox.Windows.Wmi;

/// <summary>Design vs full-charge capacity from <c>root\WMI</c>. A desktop has no such classes/instances → NotAvailable.</summary>
public static class BatteryHealthReader
{
    public const string Namespace = @"root\WMI";
    public const string StaticDataClass = "BatteryStaticData";
    public const string FullChargeClass = "BatteryFullChargedCapacity";

    public static ReaderResult<BatteryHealth> Read(IWmiQuery wmi)
    {
        int? design, full;
        try
        {
            design = Sum(wmi.Select(Namespace, StaticDataClass, ["DesignedCapacity"]), "DesignedCapacity");
            full = Sum(wmi.Select(Namespace, FullChargeClass, ["FullChargedCapacity"]), "FullChargedCapacity");
        }
        catch (WmiQueryException e)
        {
            return Fail(e.Kind.ToStatus());
        }
        catch (Exception)
        {
            return Fail(SourceStatus.ReadError); // anything that is not a classified WMI failure must not escape the reader
        }

        return design is null && full is null
            ? Fail(SourceStatus.NotAvailable)
            : ReaderResult<BatteryHealth>.Ok(BatteryHealth.Create(design, full, SourceStatus.Ok));
    }

    private static ReaderResult<BatteryHealth> Fail(SourceStatus status) => new(status, new BatteryHealth(null, null, null, status));

    /// <summary>Several batteries add up; no rows or no readable value → null.</summary>
    private static int? Sum(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows, string property)
    {
        long? total = null;
        foreach (var row in rows)
            if (WmiValue.ToLong(row.GetValueOrDefault(property)) is { } n) total = (total ?? 0) + n;
        return total is { } t and <= int.MaxValue ? (int)t : null;
    }
}
