using System.Collections.Concurrent;
using System.Diagnostics;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.Diagnostics;

/// <summary>Scan depth mode: Quick (8 s hard deadline) vs Deep (30 s default diagnostic deadline).</summary>
public enum ScanMode
{
    Quick = 0,
    Deep = 1,
}

/// <summary>Outcome of one diagnostic collector stage inside a bounded scan.</summary>
public enum ScanStageStatus
{
    Completed = 0,
    Cached = 1,
    Partial = 2,
    Denied = 3,
    TimedOut = 4,
    Canceled = 5,
    Failed = 6,
}

/// <summary>Recorded execution metadata for one stage.</summary>
public sealed record ScanStageOutcome(
    string StageId,
    ScanStageStatus Status,
    TimeSpan Duration,
    int EvidenceCount,
    string? Detail = null);

/// <summary>Result produced by one <see cref="IScanStage"/>.</summary>
public sealed record ScanStageResult(
    ScanStageStatus Status,
    IReadOnlyList<EvidenceRecord> Evidence,
    string? Detail = null);

/// <summary>Immutable execution context passed to every stage of one scan.</summary>
public sealed record ScanExecutionContext(
    string ScanId,
    ScanMode Mode,
    string EnvironmentFingerprint,
    DateTimeOffset StartedAtUtc);

/// <summary>Contract for one bounded, cancelable read-only diagnostic stage.</summary>
public interface IScanStage
{
    string StageId { get; }
    bool IsDeepOnly { get; }
    bool IsCacheable { get; }
    /// <summary>Sensitive safety facts (policy, security, pending reboot) always run live and never read from cache.</summary>
    bool IsSafetyCritical { get; }
    TimeSpan CacheTtl { get; }
    Task<ScanStageResult> ExecuteAsync(ScanExecutionContext context, CancellationToken cancellationToken);
}

/// <summary>Complete output of one bounded Quick/Deep diagnostic scan.</summary>
public sealed record BoundedScanReport(
    string ScanId,
    ScanMode Mode,
    string EnvironmentFingerprint,
    DateTimeOffset StartedAtUtc,
    TimeSpan TotalDuration,
    bool Canceled,
    bool HitDeadline,
    IReadOnlyList<ScanStageOutcome> Stages,
    IReadOnlyList<EvidenceRecord> Evidence)
{
    public bool IsPartial => HitDeadline || Stages.Any(s => s.Status is ScanStageStatus.Partial or ScanStageStatus.TimedOut or ScanStageStatus.Denied or ScanStageStatus.Failed);
}

/// <summary>Options for <see cref="BoundedScanCoordinator"/> enforcing documented Quick/Deep hard deadlines.</summary>
public sealed record BoundedScanOptions
{
    public TimeSpan QuickDeadline { get; init; } = TimeSpan.FromSeconds(8);
    public TimeSpan DeepDeadline { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan PerStageCap { get; init; } = TimeSpan.FromSeconds(6);
    public bool EnforceStoreCapOnPersist { get; init; } = true;
}

/// <summary>
/// Thread-safe cache for persistent diagnostic stage evidence keyed by <c>(StageId, EnvironmentFingerprint)</c>.
/// Automatically invalidates on boot/hardware/driver/policy fingerprint change or TTL expiry.
/// </summary>
public sealed class ScanFingerprintCache
{
    private sealed record Entry(string Fingerprint, DateTimeOffset ExpiresAtUtc, IReadOnlyList<EvidenceRecord> Evidence);
    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);

    public bool TryGet(string stageId, string environmentFingerprint, DateTimeOffset nowUtc, out IReadOnlyList<EvidenceRecord> evidence)
    {
        if (_entries.TryGetValue(stageId, out var entry)
            && string.Equals(entry.Fingerprint, environmentFingerprint, StringComparison.Ordinal)
            && nowUtc <= entry.ExpiresAtUtc)
        {
            evidence = entry.Evidence;
            return true;
        }
        evidence = [];
        return false;
    }

    public void Put(string stageId, string environmentFingerprint, DateTimeOffset expiresAtUtc, IReadOnlyList<EvidenceRecord> evidence) =>
        _entries[stageId] = new Entry(environmentFingerprint, expiresAtUtc, evidence);

    public void InvalidateAll() => _entries.Clear();
}

/// <summary>
/// bounded Quick/Deep diagnostic scan coordinator.
/// Enforces hard deadlines (8 s Quick, 30 s Deep), prompt cancellation, fingerprint-bound caching with
/// live bypass for safety-critical facts, per-stage denial/timeout isolation, and existing
/// <see cref="MeasurementStore"/> persistence with 50 MiB cap enforcement.
/// </summary>
public sealed class BoundedScanCoordinator(
    IReadOnlyList<IScanStage> stages,
    ScanFingerprintCache? cache = null,
    TimeProvider? clock = null,
    BoundedScanOptions? options = null)
{
    private readonly IReadOnlyList<IScanStage> _stages = stages ?? throw new ArgumentNullException(nameof(stages));
    private readonly ScanFingerprintCache _cache = cache ?? new ScanFingerprintCache();
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly BoundedScanOptions _options = options ?? new BoundedScanOptions();

    public async Task<BoundedScanReport> RunAsync(
        ScanMode mode,
        string environmentFingerprint,
        MeasurementStore? store = null,
        string? scanId = null,
        CancellationToken cancellationToken = default,
        Action<string, ScanStageStatus?>? onStage = null)
    {
        var effectiveScanId = string.IsNullOrWhiteSpace(scanId) ? "scan-" + Guid.NewGuid().ToString("N")[..12] : scanId;
        var startedAt = _clock.GetUtcNow();
        var deadline = mode == ScanMode.Quick ? _options.QuickDeadline : _options.DeepDeadline;
        var sw = Stopwatch.StartNew();

        var ctx = new ScanExecutionContext(effectiveScanId, mode, environmentFingerprint ?? "", startedAt);
        var outcomes = new List<ScanStageOutcome>();
        // Null status: the stage has started.
        void Record(ScanStageOutcome outcome)
        {
            outcomes.Add(outcome);
            onStage?.Invoke(outcome.StageId, outcome.Status);
        }
        var evidence = new List<EvidenceRecord>();
        var hitDeadline = false;

        using var deadlineCts = new CancellationTokenSource(deadline);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadlineCts.Token);

        foreach (var stage in _stages)
        {
            if (stage.IsDeepOnly && mode == ScanMode.Quick) continue;

            if (cancellationToken.IsCancellationRequested)
            {
                sw.Stop();
                return new BoundedScanReport(effectiveScanId, mode, ctx.EnvironmentFingerprint, startedAt, sw.Elapsed, Canceled: true, HitDeadline: false, outcomes, []);
            }

            if (deadlineCts.IsCancellationRequested)
            {
                hitDeadline = true;
                Record(new ScanStageOutcome(stage.StageId, ScanStageStatus.TimedOut, TimeSpan.Zero, 0, "scan-hard-deadline-reached"));
                continue;
            }

            // Safety-critical stages ALWAYS run live; cacheable non-safety stages reuse matching fingerprint within TTL.
            if (stage.IsCacheable && !stage.IsSafetyCritical
                && _cache.TryGet(stage.StageId, ctx.EnvironmentFingerprint, startedAt, out var cached))
            {
                Record(new ScanStageOutcome(stage.StageId, ScanStageStatus.Cached, TimeSpan.Zero, cached.Count));
                evidence.AddRange(cached);
                continue;
            }

            onStage?.Invoke(stage.StageId, null);
            var stageSw = Stopwatch.StartNew();
            var remaining = deadline - sw.Elapsed;
            if (remaining <= TimeSpan.Zero)
            {
                hitDeadline = true;
                Record(new ScanStageOutcome(stage.StageId, ScanStageStatus.TimedOut, TimeSpan.Zero, 0, "scan-hard-deadline-reached"));
                continue;
            }

            var stageTimeout = remaining < _options.PerStageCap ? remaining : _options.PerStageCap;
            using var stageTimeoutCts = new CancellationTokenSource(stageTimeout);
            using var stageLinkedCts = CancellationTokenSource.CreateLinkedTokenSource(linkedCts.Token, stageTimeoutCts.Token);

            try
            {
                var result = await stage.ExecuteAsync(ctx, stageLinkedCts.Token).ConfigureAwait(false);
                stageSw.Stop();

                Record(new ScanStageOutcome(stage.StageId, result.Status, stageSw.Elapsed, result.Evidence.Count, result.Detail));
                if (result.Evidence.Count > 0)
                {
                    evidence.AddRange(result.Evidence);
                    if (stage.IsCacheable && !stage.IsSafetyCritical && result.Status == ScanStageStatus.Completed && stage.CacheTtl > TimeSpan.Zero)
                        _cache.Put(stage.StageId, ctx.EnvironmentFingerprint, startedAt + stage.CacheTtl, result.Evidence);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                sw.Stop();
                return new BoundedScanReport(effectiveScanId, mode, ctx.EnvironmentFingerprint, startedAt, sw.Elapsed, Canceled: true, HitDeadline: false, outcomes, []);
            }
            catch (OperationCanceledException)
            {
                stageSw.Stop();
                if (deadlineCts.IsCancellationRequested) hitDeadline = true;
                Record(new ScanStageOutcome(stage.StageId, ScanStageStatus.TimedOut, stageSw.Elapsed, 0, "stage-timed-out"));
            }
            catch (UnauthorizedAccessException)
            {
                stageSw.Stop();
                Record(new ScanStageOutcome(stage.StageId, ScanStageStatus.Denied, stageSw.Elapsed, 0, "access-denied"));
            }
            catch (Exception ex)
            {
                stageSw.Stop();
                Record(new ScanStageOutcome(stage.StageId, ScanStageStatus.Failed, stageSw.Elapsed, 0, ex.GetType().Name));
            }
        }

        sw.Stop();
        if (store is not null && evidence.Count > 0)
        {
            store.RecordEvidence(evidence);
            if (_options.EnforceStoreCapOnPersist)
                store.EnforceSizeCap(nowUtc: _clock.GetUtcNow());
        }

        return new BoundedScanReport(effectiveScanId, mode, ctx.EnvironmentFingerprint, startedAt, sw.Elapsed, Canceled: false, hitDeadline, outcomes, evidence);
    }
}
