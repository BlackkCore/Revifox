using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Diagnostics;

public enum IdleDecision { Idle, Busy, Unknown }

/// <summary>Whether the PC is otherwise idle (spec section 22: probes are taken only then). Unknown (counters unreadable) is NOT idle.</summary>
public interface IIdleGate
{
    IdleDecision Check(CancellationToken ct = default);
}

public static class IdleRule
{
    // v0 assumption: calibrate on the test fleet. Median total CPU (% Processor Utility) at or below 25% over the sample counts as idle; CPU is the only signal in v0
    // (no user-input or disk-activity check yet).
    public const double MaxIdleCpuPercent = 25;

    public static IdleDecision Decide(IReadOnlyList<double> cpuPercentSamples) =>
        Stats.Median(cpuPercentSamples) is not { } m ? IdleDecision.Unknown : m <= MaxIdleCpuPercent ? IdleDecision.Idle : IdleDecision.Busy;
}

/// <summary>Real gate: three short PDH samples of total CPU.</summary>
public sealed class CounterIdleGate(ICounterSource counters) : IIdleGate
{
    public const int Samples = 3, IntervalMs = 500;

    public IdleDecision Check(CancellationToken ct = default)
    {
        var r = counters.Sample([CounterPaths.ProcessorUtility], Samples, IntervalMs, ct);
        var series = r.Status == SourceStatus.Ok ? r.Data.FirstOrDefault(s => s.Status == SourceStatus.Ok) : null;
        return series is null ? IdleDecision.Unknown : IdleRule.Decide(series.Values);
    }
}
