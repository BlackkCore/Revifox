using Revifox.Core;

namespace Revifox.Diagnostics;

public enum ProbeRunStatus { Ok, NotIdle, ProbeMissing, Failed }

/// <param name="Failed">Which probe could not produce enough valid runs (only for <see cref="ProbeRunStatus.Failed"/>), a fixed name and nothing else.</param>
public sealed record ProbeRunResult(ProbeRunStatus Status, ProbeSummary? Start, ProbeSummary? Window, ProbeSummary? File, ProbeSummary? ReadP95Ms, ProbeKind? Failed = null)
{
    public static ProbeRunResult None(ProbeRunStatus status, ProbeKind? failed = null) => new(status, null, null, null, null, failed);
}

public interface IProbeRunner
{
    ProbeRunResult Run(CancellationToken ct = default);
}

/// <summary>
/// Runs the three probes of <c>Revifox.Probes.exe</c>: 1 discarded warm-up + 5 measured runs each, median of the valid ones, only while the PC is idle (checked before AND after:
/// a PC that got busy during the run gives no result). The exe is only ever taken from the app folder (<c>baseDirectory</c>, default the app's own folder): no PATH search,
/// no working-directory lookup. Anything unusual is an explicit status, never a number.
/// </summary>
public sealed class ProbeRunner(IProcessLauncher launcher, IIdleGate idle, string? baseDirectory = null) : IProbeRunner
{
    public const string ExeName = "Revifox.Probes.exe";

    // v0 assumption: the slowest probe (200 write-through files on a hard drive) takes a few seconds; 30 s per run is far above that and still bounds a hang.
    public static readonly TimeSpan RunTimeout = TimeSpan.FromSeconds(30);

    private readonly string _exe = Path.Combine(Path.GetFullPath(baseDirectory ?? AppContext.BaseDirectory), ExeName);

    public ProbeRunResult Run(CancellationToken ct = default)
    {
        if (!File.Exists(_exe)) return ProbeRunResult.None(ProbeRunStatus.ProbeMissing);
        if (idle.Check(ct) != IdleDecision.Idle) return ProbeRunResult.None(ProbeRunStatus.NotIdle);

        var summaries = new Dictionary<ProbeKind, ProbeSummary>();
        ProbeSummary? latency = null;
        foreach (var kind in new[] { ProbeKind.Start, ProbeKind.Window, ProbeKind.File })
        {
            ct.ThrowIfCancellationRequested();
            var runs = RunProbe(kind, ct);
            if (runs is null || ResponsivenessIndex.Summarize([.. runs.Select(r => r.Ms)]) is not { } summary) return ProbeRunResult.None(ProbeRunStatus.Failed, kind);
            summaries[kind] = summary;
            if (kind == ProbeKind.File)
            {
                // The file probe is only valid with its read latency; a run without it was already dropped by RunProbe.
                latency = ResponsivenessIndex.Summarize([.. runs.Select(r => r.ReadP95Ms!.Value)]);
                if (latency is null) return ProbeRunResult.None(ProbeRunStatus.Failed, kind);
            }
        }

        // Busy (or unknown) afterwards: the PC was not idle for the whole measurement, so none of it is trusted.
        if (idle.Check(ct) != IdleDecision.Idle) return ProbeRunResult.None(ProbeRunStatus.NotIdle);
        return new ProbeRunResult(ProbeRunStatus.Ok, summaries[ProbeKind.Start], summaries[ProbeKind.Window], summaries[ProbeKind.File], latency);
    }

    /// <summary>The valid readings after the warm-up, or null when the probe could not even start. Stops once too many runs failed to reach the minimum.</summary>
    private List<ProbeReading>? RunProbe(ProbeKind kind, CancellationToken ct)
    {
        var arg = new[] { ResponsivenessIndex.Argument(kind) };
        var valid = new List<ProbeReading>();
        var invalid = 0;
        for (var i = 0; i < ResponsivenessIndex.WarmupRuns + ResponsivenessIndex.MeasuredRuns; i++)
        {
            var outcome = launcher.Run(_exe, arg, RunTimeout, ct);
            if (!outcome.Started) return null;
            if (i < ResponsivenessIndex.WarmupRuns) continue;
            var reading = !outcome.TimedOut && outcome.ExitCode == 0 ? ResponsivenessIndex.ParseReading(outcome.Stdout) : null;
            if (reading is null || (kind == ProbeKind.File && reading.ReadP95Ms is null))
            {
                if (++invalid > ResponsivenessIndex.MeasuredRuns - ResponsivenessIndex.MinValidRuns) return [];
                continue;
            }
            valid.Add(reading);
        }
        return valid;
    }
}
