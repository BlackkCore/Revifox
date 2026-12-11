using Revifox.Core;
using Xunit;

namespace Revifox.Core.Tests.Gaming;

public sealed class PresentMonAdmissionPolicyTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-pm-" + Guid.NewGuid().ToString("N"));

    public PresentMonAdmissionPolicyTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void ProductionChannel_stays_hard_blocked_and_LabChannel_requires_explicit_approval_plus_exact_x64_hash()
    {
        Assert.False(PresentMonAdmissionPolicy.ProductionCaptureAdmitted);
        Assert.False(PresentMonAdmissionPolicy.LiveCaptureAdmitted);

        var labApproval = new PresentMonLabApprovalRecord(
            AuthorizedBy: "independent-reviewer",
            AuthorizedAtUtc: new DateTimeOffset(2026, 12, 7, 1, 0, 0, TimeSpan.Zero),
            DependencyAuditId: "T-RES-PRESENT",
            ApprovedSha256Hex: PresentMonAdmissionPolicy.PinnedSha256Hex);

        // 1. Production channel MUST remain hard-blocked even when a valid lab approval record is supplied!
        var prodBlocked = PresentMonAdmissionPolicy.Evaluate(@"C:\nonexistent\PresentMon.exe", "X64", PresentMonAdmissionChannel.ProductionRelease, labApproval);
        Assert.Equal(PresentMonAdmissionStatus.BlockedPendingProductionGate, prodBlocked.Status);
        Assert.False(prodBlocked.AllowedToExecute);

        // 2. Lab channel without explicit approval record MUST stay blocked.
        var labNoApproval = PresentMonAdmissionPolicy.Evaluate(@"C:\nonexistent\PresentMon.exe", "X64", PresentMonAdmissionChannel.AuthorizedLabEvaluation, labApproval: null);
        Assert.Equal(PresentMonAdmissionStatus.BlockedPendingLabAuthorization, labNoApproval.Status);
        Assert.False(labNoApproval.AllowedToExecute);

        // 3. Lab channel with valid approval rejects ARM64, missing, wrong-size, and hash-tampered binaries.
        Assert.Equal(PresentMonAdmissionStatus.RejectedUnsupportedArchitecture,
            PresentMonAdmissionPolicy.Evaluate(@"C:\nonexistent\PresentMon.exe", "ARM64", PresentMonAdmissionChannel.AuthorizedLabEvaluation, labApproval).Status);

        Assert.Equal(PresentMonAdmissionStatus.RejectedMissingBinary,
            PresentMonAdmissionPolicy.Evaluate(Path.Combine(_dir, "missing.exe"), "X64", PresentMonAdmissionChannel.AuthorizedLabEvaluation, labApproval).Status);

        var wrongSize = Path.Combine(_dir, "small.exe");
        File.WriteAllBytes(wrongSize, [1, 2, 3]);
        Assert.Equal(PresentMonAdmissionStatus.RejectedSizeMismatch,
            PresentMonAdmissionPolicy.Evaluate(wrongSize, "X64", PresentMonAdmissionChannel.AuthorizedLabEvaluation, labApproval).Status);

        var wrongHash = Path.Combine(_dir, "tampered.exe");
        File.WriteAllBytes(wrongHash, new byte[PresentMonAdmissionPolicy.PinnedSizeBytes]);
        var hashRes = PresentMonAdmissionPolicy.Evaluate(wrongHash, "X64", PresentMonAdmissionChannel.AuthorizedLabEvaluation, labApproval);
        Assert.Equal(PresentMonAdmissionStatus.RejectedHashMismatch, hashRes.Status);
        Assert.False(hashRes.AllowedToExecute);
    }
}
