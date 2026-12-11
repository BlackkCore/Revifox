using Revifox.Core;
using Revifox.Storage;

namespace Revifox.Diagnostics;

/// <summary>Options controlling the startup launch, readiness, CPU, and I/O join.</summary>
public sealed record StartupEvidenceJoinOptions
{
    public const string CollectorVersion = StartupEvidenceJoinerCore.DefaultCollectorVersion;

    /// <summary>Fixed post-logon observation window in milliseconds (default 60s).</summary>
    public long PostLogonWindowMs { get; init; } = 60_000;

    /// <summary>Freshness TTL for emitted startup evidence records.</summary>
    public TimeSpan FreshnessWindow { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>Only Cold boots qualify for recommendation attribution; Fast Startup / Hibernate / Unknown stay blocked.</summary>
    public bool RequireColdBootForRecommendation { get; init; } = true;
}

/// <summary>
/// startup evidence joiner facade delegating to <see cref="StartupEvidenceJoinerCore"/>
/// and persisting reports into <see cref="MeasurementStore"/>.
/// </summary>
public static class StartupEvidenceJoiner
{
    public const string CapabilityStartupLaunchImpact = StartupEvidenceJoinerCore.CapabilityStartupLaunchImpact;
    public const string CapabilityCollectorOverhead = StartupEvidenceJoinerCore.CapabilityCollectorOverhead;

    public static StartupEvidenceJoinReport Join(
        StartupDiscoverySnapshot discovery,
        ReaderResult<IReadOnlyList<ProcessCounterSample>> processSamples,
        ReadinessTimingSample? readiness = null,
        MeasurementConditions? conditions = null,
        TimeProvider? clock = null,
        StartupEvidenceJoinOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var opts = options ?? new StartupEvidenceJoinOptions();
        return StartupEvidenceJoinerCore.Join(
            discovery,
            processSamples,
            readiness,
            conditions,
            clock,
            opts.PostLogonWindowMs,
            opts.FreshnessWindow,
            opts.RequireColdBootForRecommendation,
            cancellationToken);
    }

    /// <summary>Persists a completed, non-canceled <see cref="StartupEvidenceJoinReport"/> into the existing <see cref="MeasurementStore"/>.</summary>
    public static (int ObservationsStored, int EvidenceStored) Persist(StartupEvidenceJoinReport report, MeasurementStore store)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(store);
        if (report.Canceled) return (0, 0);
        var obs = store.RecordStartupObservations(report.Observations);
        var ev = store.RecordEvidence(report.Evidence);
        return (obs, ev);
    }
}
