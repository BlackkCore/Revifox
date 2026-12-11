using Revifox.Core;
using Revifox.Diagnostics;

namespace Revifox.App.Data;

public sealed partial class LiveAppData
{
    internal IPresentMonProcessRunner? PresentMonRunnerOverride { get; init; }

    /// <summary>
    /// Runs a strictly admission-gated on-demand PresentMon capture bound to exact process identity and consent.
    /// Production channel remains hard-blocked until G6 + G9 sign-off.
    /// </summary>
    public Task<(PresentMonAdmissionResult Admission, FrameCaptureReport? Capture, CaptureOverheadMetrics? Overhead)> CaptureGameFramesAsync(
        string captureId,
        string binaryPath,
        string architecture,
        GameProcessCandidate target,
        GameCaptureConsentRecord? consent,
        int durationSeconds = 60,
        PresentMonLabApprovalRecord? labApproval = null,
        PresentMonAdmissionChannel channel = PresentMonAdmissionChannel.ProductionRelease,
        CancellationToken ct = default)
    {
        if (channel != PresentMonAdmissionChannel.ProductionRelease)
            return Task.FromResult<(PresentMonAdmissionResult, FrameCaptureReport?, CaptureOverheadMetrics?)>((
                new(PresentMonAdmissionStatus.BlockedPendingLabAuthorization, channel,
                    PresentMonAdmissionPolicy.PinnedVersion, PresentMonAdmissionPolicy.PinnedSha256Hex, null,
                    "The desktop application cannot authorize a PresentMon lab capture."), null, null));

        var runner = new PresentMonLabCaptureRunner(PresentMonRunnerOverride);
        return runner.CaptureBoundGameAsync(
            captureId, binaryPath, architecture, target, consent, durationSeconds, labApproval, channel, clock: _clock, ct: ct);
    }

    /// <summary>
    /// Evaluates hardware-aware per-game graphics feasibility distinguishing requested GPU preference
    /// from observed effective rendering adapter and laptop AC/DC constraints.
    /// </summary>
    public PerGameGraphicsEvaluation EvaluatePerGameGraphics(
        string gameExecutablePathFingerprint,
        IReadOnlyList<GpuAdapterInfo> gpus,
        PowerState power,
        int osBuild,
        WindowsGpuPreference? requestedPreference = null,
        string? effectiveRenderingAdapterFingerprint = null,
        bool isLegacyDx9OrDx11Title = false) =>
        HardwareGraphicsAdvisor.EvaluateForGame(
            gameExecutablePathFingerprint,
            gpus,
            power,
            osBuild,
            requestedPreference,
            effectiveRenderingAdapterFingerprint,
            isLegacyDx9OrDx11Title);

    /// <summary>
    /// Resolves global vs per-game optimization plan enforcing streaming, battery, accessibility,
    /// and per-game exclusion precedence without enabling live temporary mutations.
    /// </summary>
    public ResolvedGameOptimizationPlan ResolveGameOptimizationPlan(
        GameLibraryEntry game,
        GlobalGamingPreferences globalPrefs,
        PerGameProfileOverride? perGameOverride,
        PowerState power,
        GamingBottleneckEvidence? bottleneck = null) =>
        GamingOptimizationPlanner.Resolve(game, globalPrefs, perGameOverride, power, bottleneck);
}
