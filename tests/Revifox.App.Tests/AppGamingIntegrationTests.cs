using System.IO;
using Revifox.App.Data;
using Revifox.Core;

namespace Revifox.App.Tests;

public sealed class AppGamingIntegrationTests
{
    [Fact]
    public async Task T_GAME_01A_01C_02_LiveAppData_enforces_production_capture_gate_and_resolves_hardware_aware_game_plan()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), "revifox-p6-" + Guid.NewGuid().ToString("N") + ".db");
        var data = new LiveAppData(dbPath);

        var now = DateTimeOffset.UtcNow;
        var target = new GameProcessCandidate(9001, now, "game.exe", "fp:game", HasRenderingSwapChain: true);
        var consent = new GameCaptureConsentRecord(true, 9001, now, "fp:game", now);

        // Production PresentMon capture remains hard-blocked.
        var (admission, capture, overhead) = await data.CaptureGameFramesAsync(
            "cap-p6", @"C:\missing\PresentMon-2.6.1-x64.exe", "X64", target, consent,
            channel: PresentMonAdmissionChannel.ProductionRelease,
            ct: TestContext.Current.CancellationToken);

        Assert.Equal(PresentMonAdmissionStatus.BlockedPendingProductionGate, admission.Status);
        Assert.Null(capture);
        Assert.Null(overhead);

        var (labAdmission, labCapture, labOverhead) = await data.CaptureGameFramesAsync(
            "cap-p6-lab", @"C:\missing\PresentMon-2.6.1-x64.exe", "X64", target, consent,
            labApproval: new PresentMonLabApprovalRecord("reviewer", now, "T-RES-PRESENT", PresentMonAdmissionPolicy.PinnedSha256Hex),
            channel: PresentMonAdmissionChannel.AuthorizedLabEvaluation,
            ct: TestContext.Current.CancellationToken);

        Assert.Equal(PresentMonAdmissionStatus.BlockedPendingLabAuthorization, labAdmission.Status);
        Assert.Null(labCapture);
        Assert.Null(labOverhead);

        // + through LiveAppData
        var igpu = new GpuAdapterInfo("i", "fp:igpu", "8086", "A7A0", "Intel Iris Xe", 128L << 20, "31.0", false, TriStateCapability.Supported, EvidenceQuality.Measured, "CIM");
        var dgpu = new GpuAdapterInfo("d", "fp:dgpu", "10DE", "2860", "NVIDIA RTX 4070", 8L << 30, "32.0", false, TriStateCapability.Supported, EvidenceQuality.Measured, "CIM");
        var ac = new PowerState(OnAc: true, 100, false, "Balanced");

        var gfx = data.EvaluatePerGameGraphics("fp:game", [igpu, dgpu], ac, osBuild: 26100, WindowsGpuPreference.HighPerformance, "fp:dgpu");
        Assert.True(gfx.IsHybridSystem);
        Assert.True(gfx.PreferenceMatchesEffectiveAdapter);
        Assert.False(gfx.HagsPhysicallyVerified);

        var plan = data.ResolveGameOptimizationPlan(
            new GameLibraryEntry("g1", "Sample Game", "game.exe", "fp:game", GameDiscoverySource.Steam),
            new GlobalGamingPreferences(UsesRecordingOrStreaming: true),
            perGameOverride: null,
            ac);
        Assert.False(plan.EffectiveDisableBackgroundCapture);
        Assert.Equal(WindowsGpuPreference.HighPerformance, plan.EffectiveGpuPreference);
    }
}
