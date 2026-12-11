using System.Text.RegularExpressions;

namespace Revifox.WinGet;

public enum WinGetLifecycleAction
{
    Install = 0,
    Update = 1,
    Uninstall = 2,
}

public enum WinGetLifecycleStatus
{
    Succeeded = 0,
    SucceededRebootRequired = 1,
    BlockedDriftOrIntegrity = 2,
    BlockedAgreementRequired = 3,
    BlockedUnverifiedSource = 4,
    BlockedInvalidArgument = 5,
    NotInstalled = 6,
    Offline = 7,
    ElevationRequired = 8,
    InteractiveRequired = 9,
    Cancelled = 10,
    Failed = 11,
    BlockedProviderAdmission = 12,
}

/// <summary>
/// Explicitly authorized WinGet lifecycle binding.
/// Revalidated against live <c>winget show --exact</c> metadata immediately before dispatch.
/// </summary>
public sealed record WinGetAuthorizedBinding(
    WinGetLifecycleAction Action,
    string SourceName,
    string PackageId,
    string ResolvedVersion,
    string VerifiedPublisher,
    string? ExpectedInstallerSha256,
    WinGetInstallScope Scope,
    bool SourceAgreementAccepted,
    bool PackageAgreementAccepted,
    bool AllowInteractiveInstaller = false);

public sealed record WinGetLifecycleItemResult(
    WinGetLifecycleAction Action,
    string PackageId,
    string ResolvedVersion,
    WinGetLifecycleStatus Status,
    int ExitCode,
    bool Reconciled,
    string Detail);

public sealed record WinGetBatchProgress(int Index, int Total, string PackageId, WinGetLifecycleStatus? CompletedStatus);

public sealed record WinGetBatchResult(
    IReadOnlyList<WinGetLifecycleItemResult> Items,
    WinGetInventory? ReconciledInventory,
    bool Cancelled)
{
    public static WinGetBatchResult ProviderNotAdmitted(IReadOnlyList<WinGetAuthorizedBinding> items) =>
        new(items.Select(item => new WinGetLifecycleItemResult(
            item.Action, item.PackageId, item.ResolvedVersion, WinGetLifecycleStatus.BlockedProviderAdmission,
            -1, false, "WinGet lifecycle requires an admitted provider and exact action authorization.")).ToArray(),
            null, Cancelled: false);

    public IReadOnlyList<WinGetLifecycleItemResult> RetryableFailures =>
        Items.Where(i => i.Status is WinGetLifecycleStatus.Failed or WinGetLifecycleStatus.Offline or WinGetLifecycleStatus.InteractiveRequired or WinGetLifecycleStatus.Cancelled).ToList();
}

/// <summary>
/// WinGet full application lifecycle manager (install, update, uninstall, batch, progress, cancellation,
/// selective retry, and post-execution inventory reconciliation).
/// Reuses <see cref="IWinGetProcessRunner"/>, <see cref="WinGetDiscoveryClient"/>, and <see cref="WinGetReader"/>.
/// Never executes arbitrary URLs, scripts, unverified sources, or user-controlled arguments, and never silently
/// accepts agreements or bypasses installer SHA-256 verification.
/// </summary>
public sealed partial class WinGetLifecycleManager(IWinGetProcessRunner runner, TimeSpan? timeout = null)
{
    private const int ErrorSuccessRebootRequired = 3010;
    private const int WinGetExitHashMismatch = unchecked((int)0x8A150011);
    private const int WinGetExitRebootRequired = unchecked((int)0x8A150109);

    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromMinutes(3);
    private readonly WinGetDiscoveryClient _discovery = new(runner, timeout);
    private readonly WinGetReader _reader = new(runner, timeout);

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafePackageIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafeVersionRegex();

    [GeneratedRegex(@"^[0-9a-fA-F]{64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Sha256HexRegex();

    public async Task<WinGetLifecycleItemResult> ExecuteAsync(
        WinGetAuthorizedBinding binding,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(binding);

        if (ct.IsCancellationRequested)
            return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.Cancelled, -1, false, "Cancelled before dispatch.");

        // 1. Strict input & source validation (blocks argument injection, URLs, scripts, unverified sources).
        if (!string.Equals(binding.SourceName, "winget", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(binding.SourceName, "msstore", StringComparison.OrdinalIgnoreCase))
        {
            return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.BlockedUnverifiedSource, -1, false,
                $"Source '{binding.SourceName}' is not an official verified WinGet source.");
        }

        if (string.IsNullOrWhiteSpace(binding.PackageId) || !SafePackageIdRegex().IsMatch(binding.PackageId)
            || string.IsNullOrWhiteSpace(binding.ResolvedVersion) || !SafeVersionRegex().IsMatch(binding.ResolvedVersion)
            || string.IsNullOrWhiteSpace(binding.VerifiedPublisher))
        {
            return new(binding.Action, binding.PackageId ?? "", binding.ResolvedVersion ?? "", WinGetLifecycleStatus.BlockedInvalidArgument, -1, false,
                "Invalid or unverified package ID, version, or publisher.");
        }

        if (!binding.SourceAgreementAccepted || !binding.PackageAgreementAccepted)
        {
            return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.BlockedAgreementRequired, -1, false,
                "Explicit source and package agreement acceptance is required; agreements are never accepted silently.");
        }

        var requiresIntegrityHash = binding.Action is WinGetLifecycleAction.Install or WinGetLifecycleAction.Update;
        if (requiresIntegrityHash && (string.IsNullOrWhiteSpace(binding.ExpectedInstallerSha256) || !Sha256HexRegex().IsMatch(binding.ExpectedInstallerSha256)))
        {
            return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.BlockedDriftOrIntegrity, -1, false,
                "Valid 64-hex installer SHA-256 binding is required for install/update operations.");
        }

        // 2. Immediate pre-dispatch revalidation against live official source metadata.
        if (requiresIntegrityHash)
        {
            var inspected = await _discovery.InspectPackageAsync(binding.PackageId, binding.SourceName, null, ct).ConfigureAwait(false);
            if (inspected.Status == WinGetDiscoveryStatus.NotInstalled)
                return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.NotInstalled, -1, false, inspected.Message);
            if (inspected.Status == WinGetDiscoveryStatus.Offline)
                return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.Offline, -1, false, inspected.Message);
            if (inspected.Status == WinGetDiscoveryStatus.AgreementRequired)
                return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.BlockedAgreementRequired, -1, false, inspected.Message);
            if (inspected.Status != WinGetDiscoveryStatus.Ok || inspected.Package is null)
                return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.BlockedDriftOrIntegrity, -1, false, $"Pre-dispatch metadata verification failed: {inspected.Message}");

            var live = inspected.Package;
            var drift =
                !string.Equals(live.Id, binding.PackageId, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(live.SourceName, binding.SourceName, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(live.Version, binding.ResolvedVersion, StringComparison.Ordinal)
                || !string.Equals(live.Publisher, binding.VerifiedPublisher, StringComparison.Ordinal)
                || !string.Equals(live.InstallerSha256, binding.ExpectedInstallerSha256, StringComparison.OrdinalIgnoreCase)
                || (binding.Scope != WinGetInstallScope.Unknown && live.Scope != WinGetInstallScope.Unknown && live.Scope != binding.Scope);

            if (drift)
            {
                return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.BlockedDriftOrIntegrity, -1, false,
                    "Package metadata drifted (version, publisher, scope, or installer SHA-256 mismatch) between approval and dispatch; refused.");
            }
        }

        // 3. Build strictly typed argument list (never --ignore-security-hash, never user-supplied custom flags).
        var args = BuildTypedArguments(binding);
        var run = await runner.RunAsync(args, _timeout, ct).ConfigureAwait(false);

        if (ct.IsCancellationRequested)
            return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.Cancelled, run.ExitCode, false, "Cancelled during WinGet execution.");
        if (!run.Launched)
            return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.NotInstalled, -1, false, "WinGet is not installed.");
        if (run.TimedOut)
            return new(binding.Action, binding.PackageId, binding.ResolvedVersion, WinGetLifecycleStatus.Failed, -1, false, "WinGet timed out.");

        var combined = run.StdOut.Trim();
        var status = ClassifyExit(run.ExitCode, combined);
        return new(binding.Action, binding.PackageId, binding.ResolvedVersion, status, run.ExitCode, Reconciled: false,
            string.IsNullOrEmpty(combined) ? status.ToString() : combined);
    }

    public async Task<WinGetBatchResult> ExecuteBatchAsync(
        IReadOnlyList<WinGetAuthorizedBinding> items,
        IProgress<WinGetBatchProgress>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        var results = new List<WinGetLifecycleItemResult>(items.Count);
        var cancelled = false;

        for (var i = 0; i < items.Count; i++)
        {
            var item = items[i];
            if (ct.IsCancellationRequested)
            {
                cancelled = true;
                results.Add(new(item.Action, item.PackageId, item.ResolvedVersion, WinGetLifecycleStatus.Cancelled, -1, false, "Skipped due to batch cancellation."));
                continue;
            }

            progress?.Report(new(i, items.Count, item.PackageId, null));
            var res = await ExecuteAsync(item, ct).ConfigureAwait(false);
            results.Add(res);
            progress?.Report(new(i + 1, items.Count, item.PackageId, res.Status));
            if (res.Status == WinGetLifecycleStatus.Cancelled)
                cancelled = true;
        }

        // Reconcile installed WinGet inventory after execution (when not cancelled).
        WinGetInventory? reconciled = null;
        if (!cancelled && results.Any(r => r.Status is WinGetLifecycleStatus.Succeeded or WinGetLifecycleStatus.SucceededRebootRequired))
        {
            reconciled = await _reader.ReadAsync(ct).ConfigureAwait(false);
            if (reconciled.Status == WinGetReadStatus.Ok)
            {
                for (var i = 0; i < results.Count; i++)
                {
                    var result = results[i];
                    if (result.Status is not (WinGetLifecycleStatus.Succeeded or WinGetLifecycleStatus.SucceededRebootRequired)
                        || result.Action == WinGetLifecycleAction.Uninstall)
                        continue;

                    var matches = reconciled.Apps.Where(app =>
                        string.Equals(app.Id, result.PackageId, StringComparison.OrdinalIgnoreCase)).ToArray();
                    results[i] = result with { Reconciled = matches is [{ } match]
                        && string.Equals(match.Version, result.ResolvedVersion, StringComparison.Ordinal) };
                }
            }
        }

        return new(results, reconciled, cancelled);
    }

    internal static IReadOnlyList<string> BuildTypedArguments(WinGetAuthorizedBinding b)
    {
        var verb = b.Action switch
        {
            WinGetLifecycleAction.Install => "install",
            WinGetLifecycleAction.Update => "upgrade",
            WinGetLifecycleAction.Uninstall => "uninstall",
            _ => throw new ArgumentOutOfRangeException(nameof(b)),
        };

        var args = new List<string>
        {
            verb,
            "--exact",
            "--id", b.PackageId,
            "--source", b.SourceName,
            "--disable-interactivity",
        };

        if (b.Action is WinGetLifecycleAction.Install or WinGetLifecycleAction.Update)
        {
            args.Add("--version");
            args.Add(b.ResolvedVersion);
            if (b.Scope == WinGetInstallScope.User) { args.Add("--scope"); args.Add("user"); }
            else if (b.Scope == WinGetInstallScope.Machine) { args.Add("--scope"); args.Add("machine"); }
            args.Add("--accept-source-agreements");
            args.Add("--accept-package-agreements");
        }

        if (b.AllowInteractiveInstaller)
        {
            args.Remove("--disable-interactivity");
            args.Add("--interactive");
        }
        else
        {
            args.Add("--silent");
        }

        return args;
    }

    private static WinGetLifecycleStatus ClassifyExit(int exitCode, string output)
    {
        if (exitCode == 0) return WinGetLifecycleStatus.Succeeded;
        if (exitCode is ErrorSuccessRebootRequired or WinGetExitRebootRequired)
            return WinGetLifecycleStatus.SucceededRebootRequired;
        if (exitCode == WinGetExitHashMismatch
            || output.Contains("Installer hash does not match", StringComparison.OrdinalIgnoreCase))
            return WinGetLifecycleStatus.BlockedDriftOrIntegrity;
        if (output.Contains("elevation", StringComparison.OrdinalIgnoreCase)
            || output.Contains("administrator", StringComparison.OrdinalIgnoreCase))
            return WinGetLifecycleStatus.ElevationRequired;
        if (output.Contains("interactive", StringComparison.OrdinalIgnoreCase))
            return WinGetLifecycleStatus.InteractiveRequired;
        if (output.Contains("agreement", StringComparison.OrdinalIgnoreCase))
            return WinGetLifecycleStatus.BlockedAgreementRequired;
        if (output.Contains("internet", StringComparison.OrdinalIgnoreCase)
            || output.Contains("network", StringComparison.OrdinalIgnoreCase)
            || output.Contains("offline", StringComparison.OrdinalIgnoreCase))
            return WinGetLifecycleStatus.Offline;
        return WinGetLifecycleStatus.Failed;
    }
}
