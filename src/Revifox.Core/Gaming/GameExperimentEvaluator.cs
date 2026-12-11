namespace Revifox.Core;

/// <summary>Primary endpoint for a guided real-game comparison.</summary>
public enum GameExperimentEndpoint
{
    OnePercentLowFps = 0,
    MeanFps = 1,
    P99FrameTimeMs = 2,
}

public sealed record GameCaptureContext(
    string GameExecutableFingerprint,
    string ResolutionKey,
    string GraphicsPresetFingerprint,
    string GpuDriverVersion);

public sealed record GameCaptureWithContext(
    FrameCaptureReport Capture,
    GameCaptureContext Context);

/// <summary>Evaluated guided real-game experiment result reusing frozen ExperimentV1 and OutcomeV1.</summary>
public sealed record GameExperimentReport(
    AppliedChange Change,
    GameExperimentEndpoint Endpoint,
    ExperimentV1 Experiment,
    OutcomeV1 Outcome,
    int RunsRemaining,
    string Summary);

/// <summary>
/// Guided matched real-game experiment evaluator.
/// Requires >= 3 valid independent captures per condition, excludes Inconclusive/lossy/mixed/short captures
/// transparently, matches capture tool version, enforces practical benefit + noise thresholds via
/// <see cref="BootExperimentEvaluator.EvaluateExperiment"/>, and preserves honest null/regression/inconclusive outcomes.
/// </summary>
public static class GameExperimentEvaluator
{
    public const string DefaultWorkloadId = "meas-01c.real-game";
    public const string DefaultWorkloadVersion = "1.1.0";

    /// <summary>
    /// Evaluates matched real-game captures while rejecting any capture whose game executable, resolution,
    /// graphics preset, or GPU driver changed between baseline and post-change runs.
    /// </summary>
    public static (GameExperimentReport Report, IReadOnlyList<string> ContextMismatchExclusions) EvaluateWithContext(
        AppliedChange change,
        IReadOnlyList<GameCaptureWithContext> captures,
        GameCaptureContext expectedContext,
        ExperimentEnvironmentV1 environment,
        DateTimeOffset nowUtc,
        GameExperimentEndpoint endpoint = GameExperimentEndpoint.OnePercentLowFps,
        double practicalEffectThreshold = 3.0,
        int minRunsPerCondition = Comparison.MinSamples)
    {
        ArgumentNullException.ThrowIfNull(captures);
        ArgumentNullException.ThrowIfNull(expectedContext);

        var matched = new List<FrameCaptureReport>();
        var mismatches = new List<string>();
        foreach (var item in captures)
        {
            var c = item.Context;
            if (!string.Equals(c.GameExecutableFingerprint, expectedContext.GameExecutableFingerprint, StringComparison.Ordinal)
                || !string.Equals(c.ResolutionKey, expectedContext.ResolutionKey, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(c.GraphicsPresetFingerprint, expectedContext.GraphicsPresetFingerprint, StringComparison.Ordinal)
                || !string.Equals(c.GpuDriverVersion, expectedContext.GpuDriverVersion, StringComparison.OrdinalIgnoreCase))
            {
                mismatches.Add($"{item.Capture.CaptureId}:context-mismatch");
                continue;
            }
            matched.Add(item.Capture);
        }

        var report = Evaluate(change, matched, environment, nowUtc, endpoint, practicalEffectThreshold, minRunsPerCondition);
        return (report, mismatches);
    }

    public static GameExperimentReport Evaluate(
        AppliedChange change,
        IReadOnlyList<FrameCaptureReport> captures,
        ExperimentEnvironmentV1 environment,
        DateTimeOffset nowUtc,
        GameExperimentEndpoint endpoint = GameExperimentEndpoint.OnePercentLowFps,
        double practicalEffectThreshold = 3.0,
        int minRunsPerCondition = Comparison.MinSamples,
        int stabilityWindowHours = BootExperimentEvaluator.DefaultStabilityWindowHours,
        IReadOnlyList<string>? adverseSignals = null,
        bool sharedBatchWindow = false)
    {
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(captures);
        ArgumentNullException.ThrowIfNull(environment);

        var ordered = captures.OrderBy(c => c.ObservedAtUtc).ToList();
        var anchorTool = ordered.LastOrDefault(c => c.Quality == CaptureQualityStatus.Valid)?.CaptureToolVersion ?? "unknown";

        var direction = endpoint == GameExperimentEndpoint.P99FrameTimeMs
            ? ComparisonDirection.LowerIsBetter
            : ComparisonDirection.HigherIsBetter;
        var unit = endpoint == GameExperimentEndpoint.P99FrameTimeMs ? "ms" : "FPS";
        var endpointName = endpoint switch
        {
            GameExperimentEndpoint.OnePercentLowFps => "game.1pct_low_fps",
            GameExperimentEndpoint.MeanFps => "game.mean_fps",
            _ => "game.p99_frametime_ms",
        };

        var baseline = new List<ExperimentSampleV1>();
        var postChange = new List<ExperimentSampleV1>();
        var excluded = new List<ExcludedObservationV1>();

        foreach (var cap in ordered)
        {
            if (cap.Quality != CaptureQualityStatus.Valid || cap.Presented is null)
            {
                excluded.Add(new ExcludedObservationV1
                {
                    ObservedAtUnix = cap.ObservedAtUtc.ToUnixTimeSeconds(),
                    Reason = $"capture-quality:{cap.Quality}",
                    BootOrSessionId = cap.CaptureId,
                });
                continue;
            }

            if (!string.Equals(cap.CaptureToolVersion, anchorTool, StringComparison.Ordinal))
            {
                excluded.Add(new ExcludedObservationV1
                {
                    ObservedAtUnix = cap.ObservedAtUtc.ToUnixTimeSeconds(),
                    Reason = $"capture-tool-mismatch:{cap.CaptureToolVersion}",
                    BootOrSessionId = cap.CaptureId,
                });
                continue;
            }

            var value = endpoint switch
            {
                GameExperimentEndpoint.OnePercentLowFps => cap.Presented.OnePercentLowFps,
                GameExperimentEndpoint.MeanFps => cap.Presented.MeanFps,
                _ => cap.Presented.P99Ms,
            };

            var sample = new ExperimentSampleV1
            {
                ObservedAtUnix = cap.ObservedAtUtc.ToUnixTimeSeconds(),
                Value = value,
                Unit = unit,
                BootOrSessionId = cap.CaptureId,
            };

            if (cap.ObservedAtUtc < change.AppliedAtUtc) baseline.Add(sample);
            else postChange.Add(sample);
        }

        var receiptId = string.IsNullOrWhiteSpace(change.ChangeId) ? change.EntryId : change.ChangeId!;
        var experiment = new ExperimentV1
        {
            SchemaVersion = ExperimentV1.CurrentSchemaVersion,
            ExperimentId = $"exp-game-{receiptId}",
            SessionId = receiptId,
            CreatedAtUnix = change.AppliedAtUtc.ToUnixTimeSeconds(),
            WorkloadId = DefaultWorkloadId,
            WorkloadVersion = DefaultWorkloadVersion,
            PrimaryEndpoint = endpointName,
            Unit = unit,
            Direction = direction,
            MinSamplesPerCondition = Math.Max(Comparison.MinSamples, minRunsPerCondition),
            PracticalEffectThreshold = Math.Max(0, practicalEffectThreshold),
            StabilityWindowHours = Math.Max(1, stabilityWindowHours),
            TargetRef = string.IsNullOrWhiteSpace(change.TargetRef) ? change.EntryId : change.TargetRef!,
            ReceiptIds = [receiptId],
            Environment = environment,
            BaselineSamples = baseline,
            PostChangeSamples = postChange,
            ExcludedObservations = excluded,
        };

        var state = change.State?.Trim().ToLowerInvariant() switch
        {
            "reverted" => ExperimentStateStatus.Reverted,
            "rebootpending" or "pendingreboot" => ExperimentStateStatus.PendingReboot,
            "conflict" => ExperimentStateStatus.Conflict,
            "failed" => ExperimentStateStatus.Failed,
            _ => ExperimentStateStatus.Applied,
        };

        var outcome = BootExperimentEvaluator.EvaluateExperiment(
            experiment: experiment,
            state: state,
            appliedAtUtc: change.AppliedAtUtc,
            nowUtc: nowUtc,
            adverseSignals: adverseSignals,
            attributionVerified: !sharedBatchWindow && state == ExperimentStateStatus.Applied,
            isReverted: state == ExperimentStateStatus.Reverted);

        var remaining = Math.Max(0, experiment.MinSamplesPerCondition - outcome.ValidAfterCount);
        var summary = $"{endpointName}: {outcome.Performance} (before={outcome.ValidBeforeCount}, after={outcome.ValidAfterCount}, excluded={outcome.ExcludedCount}, stability={outcome.Stability}).";

        return new GameExperimentReport(change, endpoint, experiment, outcome, remaining, summary);
    }
}
