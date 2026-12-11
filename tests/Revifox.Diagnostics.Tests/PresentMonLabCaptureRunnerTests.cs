using Revifox.Core;
using Revifox.Diagnostics;
using Xunit;

namespace Revifox.Diagnostics.Tests;

public sealed class PresentMonLabCaptureRunnerTests
{
    [Fact]
    public async Task CaptureAsync_refuses_unadmitted_production_and_unapproved_lab_without_invoking_runner()
    {
        var invoked = false;
        var runner = new PresentMonLabCaptureRunner(new FakeRunner((_, _, _, _) =>
        {
            invoked = true;
            return Task.FromResult((true, 0, "", false));
        }));

        var (prodAdm, prodCap) = await runner.CaptureAsync(
            "cap-prod", @"C:\missing\PresentMon-2.6.1-x64.exe", "X64", 1234, 60,
            labApproval: new PresentMonLabApprovalRecord("rev", DateTimeOffset.UtcNow, "T-RES-PRESENT", PresentMonAdmissionPolicy.PinnedSha256Hex),
            channel: PresentMonAdmissionChannel.ProductionRelease,
            ct: TestContext.Current.CancellationToken);

        Assert.Equal(PresentMonAdmissionStatus.BlockedPendingProductionGate, prodAdm.Status);
        Assert.Null(prodCap);
        Assert.False(invoked);

        var (labAdm, labCap) = await runner.CaptureAsync(
            "cap-lab", @"C:\missing\PresentMon-2.6.1-x64.exe", "X64", 1234, 60,
            labApproval: null,
            channel: PresentMonAdmissionChannel.AuthorizedLabEvaluation,
            ct: TestContext.Current.CancellationToken);

        Assert.Equal(PresentMonAdmissionStatus.BlockedPendingLabAuthorization, labAdm.Status);
        Assert.Null(labCap);
        Assert.False(invoked);
    }

    [Fact]
    public async Task T_GAME_01A_blocks_launchers_overlays_PID_reuse_and_missing_consent_before_dispatch()
    {
        var invoked = false;
        var runner = new PresentMonLabCaptureRunner(new FakeRunner((_, _, _, _) =>
        {
            invoked = true;
            return Task.FromResult((true, 0, "", false));
        }));

        var created = new DateTimeOffset(2026, 12, 7, 1, 0, 0, TimeSpan.Zero);
        var game = new GameProcessCandidate(4242, created, "game.exe", "fp:game", HasRenderingSwapChain: true, AdapterLuid: "0x1234");
        var validConsent = new GameCaptureConsentRecord(true, 4242, created, "fp:game", created);

        // 1. Launcher / overlay excluded
        var launcher = game with { ExecutableName = "steam.exe" };
        var (lAdm, _, _) = await runner.CaptureBoundGameAsync("c1", @"C:\missing\pm.exe", "X64", launcher, validConsent, 60, null, ct: TestContext.Current.CancellationToken);
        Assert.False(lAdm.AllowedToExecute);
        Assert.Contains("launcher or overlay", lAdm.Reason, StringComparison.OrdinalIgnoreCase);

        // 2. PID reuse (different ProcessCreationTimeUtc) rejected
        var reusedPid = game with { ProcessCreationTimeUtc = created.AddMinutes(5) };
        var (rAdm, _, _) = await runner.CaptureBoundGameAsync("c2", @"C:\missing\pm.exe", "X64", reusedPid, validConsent, 60, null, ct: TestContext.Current.CancellationToken);
        Assert.False(rAdm.AllowedToExecute);
        Assert.Contains("PID reuse", rAdm.Reason, StringComparison.OrdinalIgnoreCase);

        // 3. Missing consent rejected
        var (cAdm, _, _) = await runner.CaptureBoundGameAsync("c3", @"C:\missing\pm.exe", "X64", game, consent: null, 60, null, ct: TestContext.Current.CancellationToken);
        Assert.False(cAdm.AllowedToExecute);
        Assert.Contains("consent", cAdm.Reason, StringComparison.OrdinalIgnoreCase);

        Assert.False(invoked);
    }

    private sealed class FakeRunner(Func<string, IReadOnlyList<string>, TimeSpan, CancellationToken, Task<(bool, int, string, bool)>> fn) : IPresentMonProcessRunner
    {
        public Task<(bool Launched, int ExitCode, string StdOut, bool TimedOut)> RunAsync(
            string verifiedBinaryPath, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct) =>
            fn(verifiedBinaryPath, arguments, timeout, ct);
    }
}
