using System.Globalization;

namespace Revifox.Probes;

/// <summary>
/// The only thing a probe prints: one invariant-culture line, <c>ms=12.345</c> (the file probe adds <c>p95ms=0.321</c>), or <c>error=&lt;fixed code&gt;</c> with exit code 2.
/// Never a path or an exception message (both can hold the profile folder). The parser lives in Revifox.Core (ProbeProtocol); a test pins both sides together.
/// </summary>
internal static class ProbeOutput
{
    public static string Format(double ms, double? p95Ms = null)
    {
        var line = "ms=" + ms.ToString("F3", CultureInfo.InvariantCulture);
        return p95Ms is { } p ? line + " p95ms=" + p.ToString("F3", CultureInfo.InvariantCulture) : line;
    }

    /// <summary>Nearest-rank percentile (p in (0,1]); null for an empty list.</summary>
    public static double? Percentile(IReadOnlyList<double> values, double p)
    {
        if (values.Count == 0) return null;
        var sorted = values.Order().ToArray();
        var rank = (int)Math.Ceiling(p * sorted.Length);
        return sorted[Math.Clamp(rank, 1, sorted.Length) - 1];
    }
}
