using System.Diagnostics;
using System.Globalization;

namespace Revifox.Core;

/// <summary>
/// Pure, AOT-compatible startup evidence joiner shared by both <c>Revifox.Watcher</c> and <c>Revifox.Diagnostics</c>.
/// Joins typed startup discovery, bounded process CPU/I/O counters, readiness timing, and boot conditions without
/// duplicating logic or fabricating missing timing/identity data.
/// </summary>
public static class StartupEvidenceJoinerCore
{
    public const string DefaultCollectorVersion = "scan-03s/1.1.0";
    public const string CapabilityStartupLaunchImpact = "startup.launch_impact";
    public const string CapabilityCollectorOverhead = "startup.collector_overhead";

    public static readonly TimeSpan DefaultMaxObservationLag = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Computes bounded CPU-ms and I/O byte deltas between two snapshots matched strictly by
    /// <c>(ProcessId, ProcessCreationTimeUtc, ExecutableFileName, OwnerPseudoKey)</c>.
    /// Rejects PID reuse and negative/non-finite counter rollovers by marking affected entries as <see cref="SourceStatus.ReadError"/>.
    /// </summary>
    public static ReaderResult<IReadOnlyList<ProcessCounterSample>> ComputeBoundedDelta(
        ReaderResult<IReadOnlyList<ProcessCounterSample>> startSnapshot,
        ReaderResult<IReadOnlyList<ProcessCounterSample>> endSnapshot,
        DateTimeOffset? startUtc = null,
        DateTimeOffset? endUtc = null)
    {
        ArgumentNullException.ThrowIfNull(startSnapshot);
        ArgumentNullException.ThrowIfNull(endSnapshot);
        if (startSnapshot.Status != SourceStatus.Ok) return startSnapshot;
        if (endSnapshot.Status != SourceStatus.Ok) return endSnapshot;

        var startByKey = new Dictionary<(int Pid, DateTimeOffset Created, string Exe, string Owner), ProcessCounterSample>();
        foreach (var s in startSnapshot.Data)
        {
            if (s.CounterStatus != SourceStatus.Ok || s.ProcessCreationTimeUtc <= DateTimeOffset.MinValue) continue;
            startByKey[(s.ProcessId, s.ProcessCreationTimeUtc, s.ExecutableFileName.ToLowerInvariant(), s.OwnerPseudoKey)] = s;
        }

        var deltas = new List<ProcessCounterSample>(endSnapshot.Data.Count);
        foreach (var e in endSnapshot.Data)
        {
            if (e.CounterStatus != SourceStatus.Ok)
            {
                deltas.Add(e);
                continue;
            }
            var key = (e.ProcessId, e.ProcessCreationTimeUtc, e.ExecutableFileName.ToLowerInvariant(), e.OwnerPseudoKey);
            if (startByKey.TryGetValue(key, out var s) && e.Launch == s.Launch)
            {
                var cpuDelta = e.CpuMs.HasValue && s.CpuMs.HasValue ? e.CpuMs.Value - s.CpuMs.Value : (double?)null;
                var readDelta = e.ReadBytes.HasValue && s.ReadBytes.HasValue ? e.ReadBytes.Value - s.ReadBytes.Value : (long?)null;
                var writeDelta = e.WriteBytes.HasValue && s.WriteBytes.HasValue ? e.WriteBytes.Value - s.WriteBytes.Value : (long?)null;
                var invalid = (cpuDelta.HasValue && (!double.IsFinite(cpuDelta.Value) || cpuDelta.Value < 0))
                    || (readDelta.HasValue && readDelta.Value < 0)
                    || (writeDelta.HasValue && writeDelta.Value < 0);
                deltas.Add(invalid
                    ? e with { CpuMs = null, ReadBytes = null, WriteBytes = null, CounterStatus = SourceStatus.ReadError }
                    : e with { CpuMs = cpuDelta, ReadBytes = readDelta, WriteBytes = writeDelta,
                        CounterStartUtc = s.SampledAtUtc ?? startUtc, CounterEndUtc = e.SampledAtUtc ?? endUtc });
            }
            else
            {
                deltas.Add(e with { CpuMs = null, ReadBytes = null, WriteBytes = null, CounterStatus = SourceStatus.ReadError });
            }
        }
        return ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok(deltas);
    }

    public static StartupEvidenceJoinReport Join(
        StartupDiscoverySnapshot discovery,
        ReaderResult<IReadOnlyList<ProcessCounterSample>> processSamples,
        ReadinessTimingSample? readiness = null,
        MeasurementConditions? conditions = null,
        TimeProvider? clock = null,
        long postLogonWindowMs = 60_000,
        TimeSpan? freshnessWindow = null,
        bool requireColdBootForRecommendation = true,
        CancellationToken cancellationToken = default,
        TimeSpan? maxObservationLag = null)
    {
        ArgumentNullException.ThrowIfNull(discovery);
        ArgumentNullException.ThrowIfNull(processSamples);

        var windowMs = Math.Max(1_000, postLogonWindowMs);
        var time = clock ?? TimeProvider.System;
        var observedAt = time.GetUtcNow();
        var ttl = freshnessWindow is { } fw && fw > TimeSpan.Zero ? fw : TimeSpan.FromMinutes(15);
        var expiresAt = observedAt + ttl;

        var sw = Stopwatch.StartNew();
        var cpuStart = SafeSelfCpuMs();

        if (discovery.Canceled || cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            return new StartupEvidenceJoinReport(
                discovery.ScanId, observedAt, windowMs, sw.Elapsed, Math.Max(0, SafeSelfCpuMs() - cpuStart),
                Canceled: true, discovery.Context, [], [], []);
        }

        var ctx = discovery.Context;
        var samples = processSamples.Status == SourceStatus.Ok ? processSamples.Data : [];

        // Detect reused PIDs across the sample set (two different creation times for the same PID).
        var reusedPids = samples
            .Where(s => s.ProcessCreationTimeUtc > DateTimeOffset.MinValue)
            .GroupBy(s => s.ProcessId)
            .Where(g => g.Select(x => x.ProcessCreationTimeUtc).Distinct().Count() > 1)
            .Select(g => g.Key)
            .ToHashSet();

        // Detect ambiguous executable names among discovered targets within the same owner scope.
        var exeCountsByOwner = new Dictionary<(string Owner, string Exe), int>(OwnerExeComparer.Instance);
        foreach (var t in discovery.Targets)
        {
            if (string.IsNullOrWhiteSpace(t.ExecutableFileName)) continue;
            var key = (t.OwnerPseudoKey, t.ExecutableFileName);
            exeCountsByOwner[key] = exeCountsByOwner.GetValueOrDefault(key) + 1;
        }

        // Validate readiness sample correlation against the exact boot ID and boot type.
        double? correlatedReadinessMs = null;
        string? correlatedReadinessSource = null;
        string? readinessMismatchReason = null;
        if (readiness is not null)
        {
            if (readiness.Status == SourceStatus.Ok
                && readiness.ReadinessMs is { } rms && double.IsFinite(rms) && rms >= 0
                && !string.IsNullOrWhiteSpace(ctx.BootId)
                && string.Equals(readiness.BootId, ctx.BootId, StringComparison.Ordinal)
                && readiness.BootType == ctx.BootType)
            {
                correlatedReadinessMs = rms;
                correlatedReadinessSource = readiness.SourceName;
            }
            else if (readiness.Status == SourceStatus.Ok)
            {
                readinessMismatchReason = "readiness-boot-mismatch";
            }
        }

        var targetResults = new List<StartupTargetEvidence>(discovery.Targets.Count);
        var observations = new List<StartupObservationRecord>(discovery.Targets.Count);
        var evidence = new List<EvidenceRecord>(discovery.Targets.Count + 1);
        var globalBlockReason = DetermineGlobalBlockReason(ctx, conditions, requireColdBootForRecommendation, readinessMismatchReason);
        var lagLimit = maxObservationLag is { } ml && ml > TimeSpan.Zero ? ml : DefaultMaxObservationLag;

        for (var i = 0; i < discovery.Targets.Count; i++)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                sw.Stop();
                return new StartupEvidenceJoinReport(
                    discovery.ScanId, observedAt, windowMs, sw.Elapsed, Math.Max(0, SafeSelfCpuMs() - cpuStart),
                    Canceled: true, ctx, [], [], []);
            }

            var target = discovery.Targets[i];
            var joined = JoinOneTarget(
                target, ctx, processSamples.Status, samples, reusedPids, exeCountsByOwner,
                windowMs, lagLimit, correlatedReadinessMs, correlatedReadinessSource, globalBlockReason, observedAt, expiresAt, conditions);

            targetResults.Add(joined);
            observations.Add(joined.Observation);

            evidence.Add(new EvidenceRecord(
                Id: $"{discovery.ScanId}:join:{i + 1}",
                Schema: EvidenceRecord.CurrentSchema,
                ScanId: discovery.ScanId,
                ObservedAtUtc: observedAt,
                Duration: sw.Elapsed,
                ExpiresAtUtc: expiresAt,
                CollectorVersion: DefaultCollectorVersion,
                Capability: CapabilityStartupLaunchImpact,
                TargetRef: target.TargetRef,
                Scope: target.IsMachineWide ? EvidenceScope.Machine : EvidenceScope.User,
                Source: "StartupEvidenceJoiner",
                Value: $"matched={joined.LaunchMatched.ToString().ToLowerInvariant()};cpuMs={(joined.CpuMs?.ToString("F1", CultureInfo.InvariantCulture) ?? "none")};readBytes={(joined.ReadBytes?.ToString(CultureInfo.InvariantCulture) ?? "none")};writeBytes={(joined.WriteBytes?.ToString(CultureInfo.InvariantCulture) ?? "none")};readinessMs={(joined.ReadinessMs?.ToString("F1", CultureInfo.InvariantCulture) ?? "none")};eligible={joined.EligibleForRecommendation.ToString().ToLowerInvariant()}",
                Unit: "ms/bytes",
                Quality: joined.Quality,
                Reason: joined.BlockReason));
        }

        sw.Stop();
        var collectorCpuMs = Math.Max(0, SafeSelfCpuMs() - cpuStart);
        evidence.Add(new EvidenceRecord(
            Id: $"{discovery.ScanId}:overhead",
            Schema: EvidenceRecord.CurrentSchema,
            ScanId: discovery.ScanId,
            ObservedAtUtc: observedAt,
            Duration: sw.Elapsed,
            ExpiresAtUtc: expiresAt,
            CollectorVersion: DefaultCollectorVersion,
            Capability: CapabilityCollectorOverhead,
            TargetRef: ctx.BootId ?? "boot:unknown",
            Scope: EvidenceScope.Process,
            Source: "StartupEvidenceJoiner",
            Value: $"wallMs={sw.Elapsed.TotalMilliseconds.ToString("F2", CultureInfo.InvariantCulture)};cpuMs={collectorCpuMs.ToString("F2", CultureInfo.InvariantCulture)};targets={targetResults.Count}",
            Unit: "ms",
            Quality: EvidenceQuality.Measured));

        return new StartupEvidenceJoinReport(
            discovery.ScanId, observedAt, windowMs, sw.Elapsed, collectorCpuMs,
            Canceled: false, ctx, targetResults, observations, evidence);
    }

    private static StartupTargetEvidence JoinOneTarget(
        TypedStartupTarget target,
        BootLogonIdentity ctx,
        SourceStatus processSourceStatus,
        IReadOnlyList<ProcessCounterSample> samples,
        HashSet<int> reusedPids,
        Dictionary<(string Owner, string Exe), int> exeCountsByOwner,
        long windowMs,
        TimeSpan maxObservationLag,
        double? readinessMs,
        string? readinessSource,
        string? globalBlockReason,
        DateTimeOffset observedAt,
        DateTimeOffset expiresAt,
        MeasurementConditions? conditions)
    {
        StartupTargetEvidence Build(
            bool matched, int? pid, DateTimeOffset? procCreated, double? cpuMs, long? readBytes, long? writeBytes,
            EvidenceQuality quality, bool eligible, string? blockReason, string? comparableContext = null)
        {
            var obs = new StartupObservationRecord(
                RunAtUtc: observedAt,
                BootId: ctx.BootId ?? "boot:unknown",
                LogonSessionId: ctx.LogonSessionId,
                BootType: ctx.BootType,
                OwnerPseudoKey: target.OwnerPseudoKey,
                TargetRef: target.TargetRef,
                CommandFingerprint: target.CommandFingerprint,
                ObservedAtUtc: observedAt,
                WindowMs: windowMs,
                ReadinessMs: readinessMs,
                ReadinessSource: readinessSource,
                CpuMs: cpuMs,
                ReadBytes: readBytes,
                WriteBytes: writeBytes,
                LaunchMatched: matched,
                ProcessCreationUtc: procCreated,
                Quality: quality,
                Reason: blockReason,
                ExpiresAtUtc: expiresAt,
                ComparableContext: comparableContext);
            return new StartupTargetEvidence(target, obs, matched, pid, procCreated, cpuMs, readBytes, writeBytes, readinessMs, readinessSource, quality, eligible, blockReason);
        }

        if (target.Quality == EvidenceQuality.Denied)
            return Build(false, null, null, null, null, null, EvidenceQuality.Denied, false, "target-discovery-denied");
        if (!ctx.HasTrustworthyBootAndLogon)
            return Build(false, null, null, null, null, null, ctx.Quality == EvidenceQuality.Denied ? EvidenceQuality.Denied : EvidenceQuality.Unknown, false, globalBlockReason ?? "unknown-boot-or-logon-timing");
        if (processSourceStatus == SourceStatus.AccessDenied)
            return Build(false, null, null, null, null, null, EvidenceQuality.Denied, false, "process-counters-denied");
        if (processSourceStatus != SourceStatus.Ok)
            return Build(false, null, null, null, null, null, EvidenceQuality.Unknown, false, $"process-counters-{processSourceStatus.ToString().ToLowerInvariant()}");
        if (string.IsNullOrWhiteSpace(target.ExecutableFileName))
            return Build(false, null, null, null, null, null, EvidenceQuality.Unknown, false, "target-executable-unknown");
        if (string.IsNullOrWhiteSpace(target.CommandFingerprint))
            return Build(false, null, null, null, null, null, EvidenceQuality.Unknown, false, "target-command-fingerprint-missing");
        if (exeCountsByOwner.GetValueOrDefault((target.OwnerPseudoKey, target.ExecutableFileName)) > 1)
            return Build(false, null, null, null, null, null, EvidenceQuality.Unknown, false, "ambiguous-target-association");

        var windowStart = target.IsMachineWide ? (ctx.BootTimeUtc ?? ctx.LogonTimeUtc!.Value) : ctx.LogonTimeUtc!.Value;
        var windowEnd = ctx.LogonTimeUtc!.Value.AddMilliseconds(windowMs);

        var matching = samples.Where(s =>
            s.Launch is { } launch
            && launch.TargetRef == target.TargetRef && launch.OwnerPseudoKey == target.OwnerPseudoKey
            && launch.CommandFingerprint == target.CommandFingerprint
            && launch.BootId == ctx.BootId && launch.LogonSessionId == ctx.LogonSessionId
            && string.Equals(s.ExecutableFileName, target.ExecutableFileName, StringComparison.OrdinalIgnoreCase)
            && s.OwnerPseudoKey == ctx.OwnerPseudoKey
            && (s.CounterStatus == SourceStatus.AccessDenied || (s.ProcessCreationTimeUtc >= windowStart && s.ProcessCreationTimeUtc <= windowEnd)))
            .ToList();

        if (matching.Count == 0)
            return Build(false, null, null, null, null, null, EvidenceQuality.Unknown, false, globalBlockReason ?? "startup-launch-attribution-unavailable");
        if (matching.Any(m => reusedPids.Contains(m.ProcessId)))
            return Build(false, null, null, null, null, null, EvidenceQuality.Unknown, false, "reused-process-identity");
        if (matching.Count != 1)
            return Build(false, null, null, null, null, null, EvidenceQuality.Unknown, false, "ambiguous-startup-launch");
        if (matching.Any(m => m.CounterStatus == SourceStatus.AccessDenied))
            return Build(false, null, null, null, null, null, EvidenceQuality.Denied, false, "process-counters-denied");
        if (matching.Any(m => m.CounterStatus != SourceStatus.Ok))
            return Build(false, null, null, null, null, null, EvidenceQuality.Unknown, false, "process-counters-unavailable");
        if (matching.Any(m => m.ProcessCreationTimeUtc > observedAt.AddSeconds(5)))
            return Build(false, null, null, null, null, null, EvidenceQuality.Unknown, false, "invalid-future-process-creation-time");

        var earliest = matching[0];
        if (globalBlockReason is not null)
        {
            return Build(true, earliest.ProcessId, earliest.ProcessCreationTimeUtc, null, null, null, EvidenceQuality.Unknown, false, globalBlockReason);
        }

        // A process lifetime total or a late snapshot cannot represent startup work.
        if (observedAt - windowEnd > maxObservationLag || matching.Any(m =>
            m.CounterStartUtc is not { } start || m.CounterEndUtc is not { } end
            || start < ctx.LogonTimeUtc || start < m.ProcessCreationTimeUtc || end > windowEnd || end > observedAt
            || (end - start).TotalMilliseconds is < 250 or > 3000))
            return Build(true, earliest.ProcessId, earliest.ProcessCreationTimeUtc, null, null, null, EvidenceQuality.Unknown, false, "unbounded-counter-window");

        if (readinessMs is null || string.IsNullOrWhiteSpace(readinessSource)
            || conditions?.OnAc is null || string.IsNullOrWhiteSpace(conditions.PowerMode)
            || conditions.OsBuild <= 0 || conditions.OsBuild != ctx.OsBuild
            || string.IsNullOrWhiteSpace(earliest.Launch!.WorkloadFingerprint))
            return Build(true, earliest.ProcessId, earliest.ProcessCreationTimeUtc, null, null, null, EvidenceQuality.Unknown, false, "startup-comparability-unavailable");

        if (earliest.CpuMs is not >= 0 || !double.IsFinite(earliest.CpuMs.Value)
            || earliest.ReadBytes is not >= 0 || earliest.WriteBytes is not >= 0)
            return Build(true, earliest.ProcessId, earliest.ProcessCreationTimeUtc, null, null, null, EvidenceQuality.Unknown, false, "required-counter-missing");

        var logonOffset = (int)(earliest.CounterStartUtc!.Value - ctx.LogonTimeUtc!.Value).TotalSeconds / 5;
        var interval = (int)((earliest.CounterEndUtc!.Value - earliest.CounterStartUtc.Value).TotalMilliseconds / 250);
        var fingerprint = EvidenceRecord.PrivacySafeFingerprint("startup-comparable-v1",
            $"{ctx.OwnerPseudoKey}|{conditions.OnAc}|{conditions.PowerMode}|{conditions.OsBuild}|{ctx.OsUbr}|{conditions.FastStartupEffective}|{readinessSource}|{earliest.Launch.WorkloadFingerprint}|{logonOffset}|{interval}");
        return Build(true, earliest.ProcessId, earliest.ProcessCreationTimeUtc, earliest.CpuMs, earliest.ReadBytes, earliest.WriteBytes,
            EvidenceQuality.Measured, true, null, fingerprint);
    }

    private static string? DetermineGlobalBlockReason(
        BootLogonIdentity ctx,
        MeasurementConditions? conditions,
        bool requireColdBootForRecommendation,
        string? readinessMismatchReason)
    {
        if (!ctx.HasTrustworthyBootAndLogon) return "unknown-boot-or-logon-timing";
        if (conditions?.UpdateServicingDuringBoot == true) return "update-servicing-overlap";
        if (requireColdBootForRecommendation && ctx.BootType != BootType.Cold) return "non-cold-boot-type";
        if (readinessMismatchReason is not null) return readinessMismatchReason;
        return null;
    }

    private static double SafeSelfCpuMs()
    {
        try { return Process.GetCurrentProcess().TotalProcessorTime.TotalMilliseconds; }
        catch { return 0; }
    }

    private sealed class OwnerExeComparer : IEqualityComparer<(string Owner, string Exe)>
    {
        public static readonly OwnerExeComparer Instance = new();
        public bool Equals((string Owner, string Exe) x, (string Owner, string Exe) y) =>
            string.Equals(x.Owner, y.Owner, StringComparison.Ordinal)
            && string.Equals(x.Exe, y.Exe, StringComparison.OrdinalIgnoreCase);
        public int GetHashCode((string Owner, string Exe) obj) =>
            HashCode.Combine(
                StringComparer.Ordinal.GetHashCode(obj.Owner),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Exe));
    }
}
