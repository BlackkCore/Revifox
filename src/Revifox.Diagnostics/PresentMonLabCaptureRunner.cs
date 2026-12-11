using System.Diagnostics;
using System.Text;
using Revifox.Core;

namespace Revifox.Diagnostics;

/// <summary>Testable process seam for the on-demand PresentMon standalone console adapter.</summary>
public interface IPresentMonProcessRunner
{
    Task<(bool Launched, int ExitCode, string StdOut, bool TimedOut)> RunAsync(
        string verifiedBinaryPath,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken ct);
}

/// <summary>
/// Non-resident, on-demand PresentMon standalone console runner.
/// Strictly gated by <see cref="PresentMonAdmissionPolicy"/>: refuses execution unless an explicit
/// <see cref="PresentMonLabApprovalRecord"/> matches the pinned SHA-256
/// on X64. Never elevates, never injects into game processes, kills the child tree on cancel/timeout,
/// and evaluates stdout CSV directly through <see cref="PresentMonCsvParser"/> and <see cref="FrameMetricsEvaluator"/>.
/// </summary>
public sealed class PresentMonLabCaptureRunner(IPresentMonProcessRunner? runner = null)
{
    private readonly IPresentMonProcessRunner _runner = runner ?? new DefaultPresentMonProcessRunner();

    public async Task<(PresentMonAdmissionResult Admission, FrameCaptureReport? Capture, CaptureOverheadMetrics? Overhead)> CaptureBoundGameAsync(
        string captureId,
        string binaryPath,
        string architecture,
        GameProcessCandidate target,
        GameCaptureConsentRecord? consent,
        int durationSeconds,
        PresentMonLabApprovalRecord? labApproval,
        PresentMonAdmissionChannel channel = PresentMonAdmissionChannel.AuthorizedLabEvaluation,
        FrameMetricsOptions? metricsOptions = null,
        TimeProvider? clock = null,
        CancellationToken ct = default)
    {
        var binding = GameProcessClassifier.ValidateTargetAndConsent(target, consent);
        if (!binding.Allowed)
        {
            var deniedAdmission = new PresentMonAdmissionResult(
                Status: PresentMonAdmissionStatus.BlockedPendingLabAuthorization,
                Channel: channel,
                ExpectedVersion: PresentMonAdmissionPolicy.PinnedVersion,
                ExpectedSha256Hex: PresentMonAdmissionPolicy.PinnedSha256Hex,
                ObservedSha256Hex: null,
                Reason: binding.Reason);
            return (deniedAdmission, null, null);
        }

        var wallSw = Stopwatch.StartNew();
        var cpuBefore = Process.GetCurrentProcess().TotalProcessorTime;
        var (admission, capture) = await CaptureAsync(
            captureId, binaryPath, architecture, target.ProcessId, durationSeconds,
            labApproval, channel, metricsOptions, clock, ct).ConfigureAwait(false);
        wallSw.Stop();
        var cpuDeltaMs = Math.Max(0, (Process.GetCurrentProcess().TotalProcessorTime - cpuBefore).TotalMilliseconds);

        if (!admission.AllowedToExecute || capture is null)
            return (admission, capture, null);

        var overhead = new CaptureOverheadMetrics(
            WallDurationMs: wallSw.Elapsed.TotalMilliseconds,
            RunnerCpuTimeMs: cpuDeltaMs,
            ParsedFrameRows: capture.TotalEventCount);
        return (admission, capture, overhead);
    }

    public async Task<(PresentMonAdmissionResult Admission, FrameCaptureReport? Capture)> CaptureAsync(
        string captureId,
        string binaryPath,
        string architecture,
        int targetProcessId,
        int durationSeconds,
        PresentMonLabApprovalRecord? labApproval,
        PresentMonAdmissionChannel channel = PresentMonAdmissionChannel.AuthorizedLabEvaluation,
        FrameMetricsOptions? metricsOptions = null,
        TimeProvider? clock = null,
        CancellationToken ct = default)
    {
        var admission = PresentMonAdmissionPolicy.Evaluate(binaryPath, architecture, channel, labApproval);
        if (!admission.AllowedToExecute)
            return (admission, null);

        var clampedSec = Math.Clamp(durationSeconds, 10, 300);
        var args = new[]
        {
            "--process_id", targetProcessId.ToString(),
            "--timed", clampedSec.ToString(),
            "--output_stdout",
            "--no_top",
            "--stop_existing_session",
        };

        var timeout = TimeSpan.FromSeconds(clampedSec + 15);
        var res = await _runner.RunAsync(binaryPath, args, timeout, ct).ConfigureAwait(false);
        var now = (clock ?? TimeProvider.System).GetUtcNow();

        if (!res.Launched || res.TimedOut || res.ExitCode != 0)
        {
            var reason = !res.Launched ? "PresentMon process could not be launched."
                : res.TimedOut ? "PresentMon capture timed out."
                : $"PresentMon exited with code {res.ExitCode}.";
            var failed = new FrameCaptureReport(
                captureId, now, PresentMonAdmissionPolicy.PinnedVersion,
                CaptureQualityStatus.InconclusiveInsufficientFrames,
                0, 0, 0, [], null, null, reason);
            return (admission, failed);
        }

        var samples = PresentMonCsvParser.Parse(res.StdOut);
        var report = FrameMetricsEvaluator.Evaluate(
            captureId, now, PresentMonAdmissionPolicy.PinnedVersion, samples, lostEventCount: 0, options: metricsOptions);
        return (admission, report);
    }

    private sealed class DefaultPresentMonProcessRunner : IPresentMonProcessRunner
    {
        public async Task<(bool Launched, int ExitCode, string StdOut, bool TimedOut)> RunAsync(
            string verifiedBinaryPath,
            IReadOnlyList<string> arguments,
            TimeSpan timeout,
            CancellationToken ct)
        {
            var psi = new ProcessStartInfo(verifiedBinaryPath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
            };
            foreach (var a in arguments) psi.ArgumentList.Add(a);

            Process? p;
            try { p = Process.Start(psi); }
            catch (Exception) { return (false, -1, "", false); }
            if (p is null) return (false, -1, "", false);

            using (p)
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(timeout);
                var stdoutTask = p.StandardOutput.ReadToEndAsync(cts.Token);
                var stderrTask = p.StandardError.BaseStream.CopyToAsync(Stream.Null, cts.Token);
                try
                {
                    await p.WaitForExitAsync(cts.Token).ConfigureAwait(false);
                    var stdout = await stdoutTask.ConfigureAwait(false);
                    return (true, p.ExitCode, stdout, false);
                }
                catch (OperationCanceledException)
                {
                    try { p.Kill(entireProcessTree: true); } catch { }
                    _ = stderrTask.Exception;
                    if (ct.IsCancellationRequested) throw;
                    return (true, -1, "", true);
                }
            }
        }
    }
}
