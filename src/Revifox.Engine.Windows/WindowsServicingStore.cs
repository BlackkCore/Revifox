using Revifox.Core;
using Revifox.Windows;
using System.Diagnostics;
using Revifox.Core.Optimization;

namespace Revifox.Engine.Windows;

public interface IWindowsServicingStore
{
    ServicingOperationResult RunHealthOperation(ServicingOperationKind kind, ServicingPreconditions preconditions, CancellationToken cancellationToken = default);
    ServicingOperationResult SetOptionalFeature(string featureName, bool enable, bool priorEnabled, ServicingPreconditions preconditions, CancellationToken cancellationToken = default);

    /// <summary>True enabled, false disabled, null when the state cannot be read exactly.</summary>
    bool? ReadOptionalFeature(string featureName, CancellationToken cancellationToken = default) => null;
}

/// <summary>
/// trusted Windows servicing and repair adapter invoking strictly
/// <c>%SystemRoot%\System32\dism.exe</c> and <c>%SystemRoot%\System32\sfc.exe</c> via
/// <see cref="ProcessStartInfo.ArgumentList"/> (no shell), enforcing <see cref="WindowsServicingPolicy"/>,
/// cancellation, reboot exit code <c>3010</c>, and honest non-rollback disclosure.
/// </summary>
public sealed class WindowsServicingStore : IWindowsServicingStore
{
    private const int ErrorSuccessRebootRequired = 3010;
    private readonly Func<string, IReadOnlyList<string>, CancellationToken, (int ExitCode, string StdOut, string StdErr, bool Cancelled)> _runner;

    public WindowsServicingStore(
        Func<string, IReadOnlyList<string>, CancellationToken, (int ExitCode, string StdOut, string StdErr, bool Cancelled)>? runner = null)
    {
        _runner = runner ?? RunTrustedSystemTool;
    }

    public ServicingOperationResult RunHealthOperation(
        ServicingOperationKind kind,
        ServicingPreconditions preconditions,
        CancellationToken cancellationToken = default)
    {
        if (kind is ServicingOperationKind.EnableOptionalFeature or ServicingOperationKind.DisableOptionalFeature)
            throw new ArgumentException("Use SetOptionalFeature for optional feature operations.", nameof(kind));

        if (cancellationToken.IsCancellationRequested)
            return new(kind, ServicingOutcomeStatus.Cancelled, IsReversible: false,
                RecoveryDisclosure: "CBS/DISM component store repairs and SFC scans cannot be rolled back by Revifox Undo.",
                Detail: RuntimeText.T("sv.cancelledBefore", "Cancelled before it started."));

        if (WindowsServicingPolicy.ValidatePreconditions(kind, preconditions) is { } blocked)
            return blocked;

        var (tool, args) = kind switch
        {
            ServicingOperationKind.CheckHealth => ("dism.exe", (IReadOnlyList<string>)["/Online", "/Cleanup-Image", "/CheckHealth"]),
            ServicingOperationKind.ScanHealth => ("dism.exe", ["/Online", "/Cleanup-Image", "/ScanHealth"]),
            ServicingOperationKind.RestoreHealth => ("dism.exe", ["/Online", "/Cleanup-Image", "/RestoreHealth"]),
            ServicingOperationKind.VerifySystemFiles => ("sfc.exe", ["/verifyonly"]),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

        var (exit, _, stderr, cancelled) = _runner(tool, args, cancellationToken);
        const string disclosure = "CBS/DISM component store repairs and SFC scans cannot be rolled back by Revifox Undo.";
        if (cancelled)
            return new(kind, ServicingOutcomeStatus.Cancelled, false, disclosure, exit, Detail: RuntimeText.T("sv.cancelledDuring", "Cancelled while running."));

        var status = exit switch
        {
            0 => ServicingOutcomeStatus.Succeeded,
            ErrorSuccessRebootRequired => ServicingOutcomeStatus.SucceededRebootRequired,
            _ => ServicingOutcomeStatus.Failed,
        };
        return new(kind, status, IsReversible: false, disclosure, exit, Detail: stderr.Trim());
    }

    public ServicingOperationResult SetOptionalFeature(
        string featureName,
        bool enable,
        bool priorEnabled,
        ServicingPreconditions preconditions,
        CancellationToken cancellationToken = default)
    {
        var kind = enable ? ServicingOperationKind.EnableOptionalFeature : ServicingOperationKind.DisableOptionalFeature;
        const string disclosure = "Optional feature state change is reversible by restoring the captured prior enable/disable state (may require reboot).";

        if (cancellationToken.IsCancellationRequested)
            return new(kind, ServicingOutcomeStatus.Cancelled, true, disclosure, TargetFeatureName: featureName, PriorFeatureEnabled: priorEnabled, Detail: RuntimeText.T("sv.cancelledBefore", "Cancelled before it started."));

        if (WindowsServicingPolicy.ValidatePreconditions(kind, preconditions, featureName) is { } blocked)
            return blocked with { PriorFeatureEnabled = priorEnabled };

        var args = enable
            ? new[] { "/Online", "/Enable-Feature", $"/FeatureName:{featureName}", "/NoRestart" }
            : new[] { "/Online", "/Disable-Feature", $"/FeatureName:{featureName}", "/NoRestart" };

        var (exit, _, stderr, cancelled) = _runner("dism.exe", args, cancellationToken);
        if (cancelled)
            return new(kind, ServicingOutcomeStatus.Cancelled, true, disclosure, exit, featureName, priorEnabled, RuntimeText.T("sv.cancelledDuring", "Cancelled while running."));

        var status = exit switch
        {
            0 => ServicingOutcomeStatus.Succeeded,
            ErrorSuccessRebootRequired => ServicingOutcomeStatus.SucceededRebootRequired,
            _ => ServicingOutcomeStatus.Failed,
        };
        return new(kind, status, IsReversible: true, disclosure, exit, featureName, priorEnabled, stderr.Trim());
    }

    public bool? ReadOptionalFeature(string featureName, CancellationToken cancellationToken = default)
    {
        if (!WindowsServicingPolicy.IsAllowedOptionalFeature(featureName)) return null;
        var (exit, stdout, _, cancelled) = _runner("dism.exe", ["/Online", "/English", "/Get-FeatureInfo", $"/FeatureName:{featureName}"], cancellationToken);
        if (exit != 0 || cancelled) return null;
        var state = stdout.Split('\n').Select(line => line.Split(':', 2)).FirstOrDefault(p => p.Length == 2 && p[0].Trim() == "State")?[1].Trim();
        // A pending state reads as where it is heading, so Verify accepts a change that waits for a restart; the pending-reboot check blocks the next write.
        return state switch
        {
            "Enabled" or "Enable Pending" => true,
            "Disabled" or "Disable Pending" or "Disabled with Payload Removed" => false, // payload removed (common for .NET 3.5): off now, Enable fetches it
            _ => null,
        };
    }

    private static (int ExitCode, string StdOut, string StdErr, bool Cancelled) RunTrustedSystemTool(
        string toolName,
        IReadOnlyList<string> args,
        CancellationToken ct)
    {
        if (toolName is not ("dism.exe" or "sfc.exe"))
            throw new InvalidOperationException($"Untrusted servicing binary '{toolName}' refused.");

        var exe = Path.Combine(Environment.SystemDirectory, toolName);
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        return BoundedWindowsTool.Run(psi, TimeSpan.FromMinutes(30), ct);
    }
}
