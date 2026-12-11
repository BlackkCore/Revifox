namespace Revifox.Core;

/// <summary>Zero value is the safe one: <c>default</c> is a dry run, which never produces a result.</summary>
public enum ApplyMode { DryRun, Committed }

/// <summary>One journal entry of an applied change. Only <see cref="ApplyMode.Committed"/> entries are real (<see cref="IsRealCommit"/>); a dry run changed nothing, so it must never be credited with a measurement.</summary>
public sealed record AppliedChange(
    string EntryId,
    string Title,
    DateTimeOffset AppliedAtUtc,
    ApplyMode Mode,
    DateTimeOffset? RevertedAtUtc = null,
    string? BatchId = null,
    string? ChangeId = null,
    string? State = null,
    string? TargetRef = null)
{
    public bool IsRealCommit => Mode == ApplyMode.Committed;
    public bool IsReverted => RevertedAtUtc.HasValue;
}

/// <summary>Where the applied changes come from (the engine journal). May contain dry-run rows; <see cref="ChangeMeasurement"/> drops them.</summary>
public interface IAppliedChangeSource
{
    IReadOnlyList<AppliedChange> Read();
}

/// <summary><paramref name="Result"/> is null while pending (fewer than <paramref name="BootsNeeded"/> comparable boots since the apply).</summary>
public sealed record MeasuredChange(AppliedChange Change, ComparisonResult? Result, int BootsSeen, int BootsNeeded)
{
    public bool IsPending => Result is null;
}

/// <summary>Before/after of real applied changes on the comparable-boot series; pure and deterministic.</summary>
public static class ChangeMeasurement
{
    /// <summary>Real commits only (dry runs are dropped here, first). Each change compares its last comparable boots before the apply with the first ones after it and before the next later change.</summary>
    public static IReadOnlyList<MeasuredChange> Measure(
        IReadOnlyList<AppliedChange> changes,
        IReadOnlyList<BootRecord> boots,
        IEnumerable<DateTimeOffset> servicingInstallTimesUtc,
        double practicalEffectThresholdSeconds = BootExperimentEvaluator.DefaultPracticalBenefitThresholdSeconds)
    {
        var real = changes.Where(c => c.IsRealCommit).OrderBy(c => c.AppliedAtUtc).ToList();
        if (real.Count == 0) return [];
        var series = BootSelector.SelectComparable(boots, servicingInstallTimesUtc)
            .Select(b => new ComparisonSample(b.BootTimeUtc, b.TotalMs!.Value / 1000.0, "s", null)).ToList();
        var window = StepChangeOptions.DefaultWindowSize;

        var result = new List<MeasuredChange>(real.Count);
        foreach (var c in real)
        {
            // Entries in the same batch (or applied at the same instant) share their measurement window; only a later batch or a revert closes it.
            var next = real
                .Where(x => x.AppliedAtUtc > c.AppliedAtUtc
                    && (string.IsNullOrEmpty(c.BatchId) || !string.Equals(x.BatchId, c.BatchId, StringComparison.Ordinal)))
                .Select(x => x.AppliedAtUtc)
                .DefaultIfEmpty(DateTimeOffset.MaxValue)
                .Min();
            if (c.RevertedAtUtc is { } rev && rev < next) next = rev;
            var before = series.Where(s => s.At < c.AppliedAtUtc).TakeLast(window).ToList();
            var after = series.Where(s => s.At > c.AppliedAtUtc && s.At < next).Take(window).ToList();
            var r = Comparison.Compare(before, after, ComparisonDirection.LowerIsBetter, MeasurementKind.Measured, practicalEffectThresholdSeconds);
            // Compare may say Improved with 2 after-boots (Preliminary); no claim is made below the minimum.
            // If a change was already reverted before collecting MinSamples boots, it can no longer gain new post-change boots: report NotEnoughData honestly instead of pending forever.
            var stillWaiting = r.AfterCount < Comparison.MinSamples && !c.IsReverted;
            result.Add(stillWaiting
                ? new MeasuredChange(c, null, r.AfterCount, Comparison.MinSamples)
                : new MeasuredChange(c, r, r.AfterCount, Comparison.MinSamples));
        }
        return result;
    }
}
