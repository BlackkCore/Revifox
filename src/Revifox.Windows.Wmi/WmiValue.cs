using System.Globalization;

namespace Revifox.Windows.Wmi;

internal static class WmiValue
{
    public static long? ToLong(object? v)
    {
        try { return v is null or string ? null : Convert.ToInt64(v, CultureInfo.InvariantCulture); }
        catch (Exception e) when (e is OverflowException or InvalidCastException or FormatException) { return null; }
    }

    public static int? ToInt(object? v) => ToLong(v) is { } l and >= int.MinValue and <= int.MaxValue ? (int)l : null;

    public static string? ToText(object? v) => v?.ToString();
}
