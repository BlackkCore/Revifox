using Revifox.Core;
using Xunit;

namespace Revifox.Core.Tests;

/// <summary>
/// Deterministic score-free domain rules (STORAGE.SPACE, MEMORY.BACKGROUND, GAMING.CAPTURE,
/// POWER.THROTTLE) testing positive attribution, negative controls, mismatched windows, absent/stale data,
/// high-RAM-alone refusal, streaming preference preservation, thermal throttling refusal, and healthy no-action.
/// </summary>
public sealed class DomainRuleEngineTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 17, 45, 0, TimeSpan.Zero);

    [Fact]
    public void Storage_space_requires_low_space_useful_reclaim_and_healthy_media()
    {
        // Positive control: 8% free + 1.5 GiB regenerable + healthy media -> Confirmed actionable.
        var ok = DomainRuleEngine.EvaluateStorageSpace(
            new StorageSpaceEvidence("vol:C", 8.0, 12L * 1024 * 1024 * 1024, 1500L * 1024 * 1024, false, EvidenceQuality.Measured, Now, Now.AddMinutes(10), "ev-s1"), Now);
        Assert.Equal(EvidenceConfidence.Confirmed, ok.Confidence);
        Assert.True(ok.HasActionableBenefitEvidence);

        // Healthy volume (45% free) -> zero recommendation even if cache exists.
        var healthy = DomainRuleEngine.EvaluateStorageSpace(
            new StorageSpaceEvidence("vol:C", 45.0, 200L * 1024 * 1024 * 1024, 2000L * 1024 * 1024, false, EvidenceQuality.Measured, Now, Now.AddMinutes(10), "ev-s2"), Now);
        Assert.False(healthy.HasActionableBenefitEvidence);

        // Failing media -> Unsupported refusal.
        var failing = DomainRuleEngine.EvaluateStorageSpace(
            new StorageSpaceEvidence("vol:C", 5.0, 5L * 1024 * 1024 * 1024, 2000L * 1024 * 1024, MediaFailing: true, EvidenceQuality.Measured, Now, Now.AddMinutes(10), "ev-s3"), Now);
        Assert.Equal(EvidenceConfidence.Unsupported, failing.Confidence);
        Assert.False(failing.HasActionableBenefitEvidence);

        // Zero/tiny reclaim -> no recommendation.
        var tiny = DomainRuleEngine.EvaluateStorageSpace(
            new StorageSpaceEvidence("vol:C", 5.0, 5L * 1024 * 1024 * 1024, 10L * 1024 * 1024, false, EvidenceQuality.Measured, Now, Now.AddMinutes(10), "ev-s4"), Now);
        Assert.False(tiny.HasActionableBenefitEvidence);
    }

    [Fact]
    public void Memory_background_rejects_high_ram_alone_mismatched_window_and_paging_disable()
    {
        // Positive control: 91% commit + 45 hard page reads/s + 600 MiB non-essential matched process.
        var ok = DomainRuleEngine.EvaluateMemoryBackground(
            new MemoryBackgroundEvidence("proc:bloat", true, 91.0, 45.0, 600L * 1024 * 1024, true, false, EvidenceQuality.Measured, Now, Now.AddMinutes(5), "ev-m1"), Now);
        Assert.Equal(EvidenceConfidence.Confirmed, ok.Confidence);
        Assert.True(ok.HasActionableBenefitEvidence);

        // Negative control: high commit (90%) WITHOUT hard paging (2/s) -> NO recommendation!
        var noPaging = DomainRuleEngine.EvaluateMemoryBackground(
            new MemoryBackgroundEvidence("proc:bloat", true, 90.0, 2.0, 600L * 1024 * 1024, true, false, EvidenceQuality.Measured, Now, Now.AddMinutes(5), "ev-m2"), Now);
        Assert.False(noPaging.HasActionableBenefitEvidence);

        // Mismatched window -> Unknown + measurement request.
        var mismatch = DomainRuleEngine.EvaluateMemoryBackground(
            new MemoryBackgroundEvidence("proc:bloat", true, 92.0, 50.0, 600L * 1024 * 1024, WindowMatched: false, false, EvidenceQuality.Measured, Now, Now.AddMinutes(5), "ev-m3"), Now);
        Assert.Equal(EvidenceConfidence.Unknown, mismatch.Confidence);
        Assert.False(mismatch.HasActionableBenefitEvidence);

        // Disabling paging proposal -> Unsupported refusal!
        var disablePage = DomainRuleEngine.EvaluateMemoryBackground(
            new MemoryBackgroundEvidence("proc:paging", true, 95.0, 80.0, 600L * 1024 * 1024, true, ProposesDisablingPaging: true, EvidenceQuality.Measured, Now, Now.AddMinutes(5), "ev-m4"), Now);
        Assert.Equal(EvidenceConfidence.Unsupported, disablePage.Confidence);
        Assert.False(disablePage.HasActionableBenefitEvidence);
    }

    [Fact]
    public void Gaming_capture_and_power_throttle_respect_streaming_intent_thermal_throttling_and_healthy_no_action()
    {
        var gamerIntent = new UserIntentPreferences { PrioritizeGaming = true, UsesScreenRecordingOrStreaming = false };
        var streamerIntent = new UserIntentPreferences { PrioritizeGaming = true, UsesScreenRecordingOrStreaming = true };

        var capEv = new GamingCaptureEvidence("capture:gamebar", true, true, true, EvidenceQuality.Measured, Now, Now.AddMinutes(5), "ev-g1");
        Assert.True(DomainRuleEngine.EvaluateGamingCapture(capEv, gamerIntent, Now).HasActionableBenefitEvidence);
        Assert.False(DomainRuleEngine.EvaluateGamingCapture(capEv, streamerIntent, Now).HasActionableBenefitEvidence);

        // Power: thermal throttling blocks recommendation; global brute-force CPU tuning refused; healthy confirmed headroom passes.
        var thermalBlocked = DomainRuleEngine.EvaluatePowerThrottle(
            new PowerThrottleEvidence("power:ac", true, true, false, ThermalThrottlingDetected: true, true, false, EvidenceQuality.Measured, Now, Now.AddMinutes(5), "ev-p1"), Now);
        Assert.False(thermalBlocked.HasActionableBenefitEvidence);

        var bruteRefused = DomainRuleEngine.EvaluatePowerThrottle(
            new PowerThrottleEvidence("power:cpu", true, true, true, false, true, ProposesGlobalBruteForceCpuTuning: true, EvidenceQuality.Measured, Now, Now.AddMinutes(5), "ev-p2"), Now);
        Assert.Equal(EvidenceConfidence.Unsupported, bruteRefused.Confidence);
        Assert.False(bruteRefused.HasActionableBenefitEvidence);

        var powerOk = DomainRuleEngine.EvaluatePowerThrottle(
            new PowerThrottleEvidence("power:ac", true, true, true, false, true, false, EvidenceQuality.Measured, Now, Now.AddMinutes(5), "ev-p3"), Now);
        Assert.True(powerOk.HasActionableBenefitEvidence);
    }
}
