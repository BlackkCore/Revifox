using System.Globalization;

namespace Revifox.Core;

/// <summary>
/// Read-only PresentMon v1/v2 console CSV parser (parser contract).
/// Parses by canonical header name, preserves missing/dropped displayed intervals as null (never zero-filled),
/// separates generated/repeated/application-rendered frame types, and performs no process execution or injection.
/// </summary>
public static class PresentMonCsvParser
{
    public const int MaxRows = 250_000;

    public static IReadOnlyList<PresentMonFrameSample> Parse(string csvContent)
    {
        if (string.IsNullOrWhiteSpace(csvContent)) return [];

        using var reader = new StringReader(csvContent);
        var headerLine = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(headerLine)) return [];

        var cols = headerLine.Split(',');
        var index = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < cols.Length; i++)
            index[cols[i].Trim()] = i;

        var timeIdx = FirstCol(index, "TimeInSeconds", "CPUStartTime");
        var pidIdx = FirstCol(index, "ProcessID");
        var swapIdx = FirstCol(index, "SwapChainAddress");
        var modeIdx = FirstCol(index, "PresentMode");
        var frameMsIdx = FirstCol(index, "FrameTime", "MsBetweenPresents");
        var dispMsIdx = FirstCol(index, "DisplayedTime", "MsBetweenDisplayChange");
        var cpuBusyIdx = FirstCol(index, "CPUBusy");
        var gpuBusyIdx = FirstCol(index, "GPUBusy");
        var droppedIdx = FirstCol(index, "Dropped");
        var frameTypeIdx = FirstCol(index, "FrameType");

        if (timeIdx < 0 || frameMsIdx < 0) return [];

        var list = new List<PresentMonFrameSample>();
        string? line;
        while ((line = reader.ReadLine()) is not null && list.Count < MaxRows)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            var parts = line.Split(',');

            var timeSec = ParseDouble(parts, timeIdx);
            var frameMs = ParseDouble(parts, frameMsIdx);
            if (!timeSec.HasValue || !frameMs.HasValue || frameMs.Value <= 0) continue;

            var pid = ParseInt(parts, pidIdx) ?? 0;
            var swap = GetString(parts, swapIdx) ?? "0x0";
            var mode = GetString(parts, modeIdx) ?? "Unknown";
            var dropped = ParseDropped(parts, droppedIdx);
            var rawDisp = ParseDouble(parts, dispMsIdx);
            // Dropped or non-positive displayed intervals stay null — NEVER substitute zero!
            double? dispMs = !dropped && rawDisp is > 0 ? rawDisp : null;
            var cpuBusy = ParseDouble(parts, cpuBusyIdx);
            var gpuBusy = ParseDouble(parts, gpuBusyIdx);
            var kind = ParseFrameKind(GetString(parts, frameTypeIdx));

            list.Add(new PresentMonFrameSample(
                TimeInSeconds: timeSec.Value,
                ProcessId: pid,
                SwapChainAddress: swap,
                PresentMode: mode,
                FrameTimeMs: frameMs.Value,
                DisplayedTimeMs: dispMs,
                CpuBusyMs: cpuBusy,
                GpuBusyMs: gpuBusy,
                Dropped: dropped,
                FrameKind: kind));
        }

        return list;
    }

    private static int FirstCol(Dictionary<string, int> index, params string[] names)
    {
        foreach (var n in names)
            if (index.TryGetValue(n, out var i)) return i;
        return -1;
    }

    private static string? GetString(string[] parts, int idx) =>
        idx >= 0 && idx < parts.Length ? parts[idx].Trim() : null;

    private static double? ParseDouble(string[] parts, int idx)
    {
        var raw = GetString(parts, idx);
        if (string.IsNullOrWhiteSpace(raw) || raw.Equals("NA", StringComparison.OrdinalIgnoreCase))
            return null;
        return double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var v) && double.IsFinite(v) ? v : null;
    }

    private static int? ParseInt(string[] parts, int idx)
    {
        var raw = GetString(parts, idx);
        return int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : null;
    }

    private static bool ParseDropped(string[] parts, int idx)
    {
        var raw = GetString(parts, idx);
        return raw is not null && (raw == "1" || raw.Equals("true", StringComparison.OrdinalIgnoreCase));
    }

    private static FrameKind ParseFrameKind(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Equals("NA", StringComparison.OrdinalIgnoreCase))
            return FrameKind.Unknown;
        if (raw.Equals("Application", StringComparison.OrdinalIgnoreCase)
            || raw.Equals("Rendered", StringComparison.OrdinalIgnoreCase)
            || raw.Equals("NotSet", StringComparison.OrdinalIgnoreCase))
            return FrameKind.ApplicationRendered;
        if (raw.Contains("Generated", StringComparison.OrdinalIgnoreCase)
            || raw.Contains("AFMF", StringComparison.OrdinalIgnoreCase)
            || raw.Contains("FG", StringComparison.OrdinalIgnoreCase))
            return FrameKind.Generated;
        if (raw.Contains("Repeated", StringComparison.OrdinalIgnoreCase))
            return FrameKind.Repeated;
        return FrameKind.Unknown;
    }
}
