using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Revifox.Core;
using Revifox.Ipc.Client;
using Revifox.Ipc.Contracts;
using Revifox.Windows.Security;

namespace Revifox.App.Engine;

/// <summary>Where the numbers on the Review &amp; Apply and Changes screens come from. Always shown to the user (never hidden behind a plain "connected").</summary>
public enum EngineConnection
{
    /// <summary>No engine process is running right now (the engine starts on demand when you preview, apply, or undo).</summary>
    Unavailable,
    /// <summary>A real engine answered over the approved pipe protocol.</summary>
    Connected,
    /// <summary>A built-in stand-in that answers from fixture data. Never mixed with real answers; every screen labels it.</summary>
    Simulated,
}

/// <summary>One change of an entry. <see cref="ChangeId"/>/<see cref="State"/> are the engine's journal id and state (set after a real apply).</summary>
public sealed record PlanChange(string Description, string? Current, string Target, string Note, string? ChangeId = null, WireChangeState? State = null);

/// <summary><see cref="Tier"/> and <see cref="Reversibility"/> are what the ENGINE resolved from its own catalog (null when it could not), never the app's catalog view.</summary>
public sealed record PlanEntry(string EntryId, WireDisposition Disposition, string Reason, IReadOnlyList<PlanChange> Changes, WireTier? Tier = null, WireReversibility? Reversibility = null, string? Digest = null, bool Untested = false, bool OutOfSupport = false);

/// <summary>The engine's reply to a dry-run plan. <see cref="DryRun"/> is what the ENGINE said; the app never decides it.</summary>
public sealed record PlanResult(bool DryRun, string ModeReason, IReadOnlyList<PlanEntry> Entries, IReadOnlyList<string> PreflightIssues, bool Halted, string? HaltReason);

public sealed record SafeFixItem(string EntryId, string Title, string Explanation);

/// <summary>
/// What a startup preview request carries, and nothing more: the template entry id and the opaque startup token (<see cref="StartupTargetToken.For"/>).
/// Never a program name, path, command or publisher; the title shown to the user stays in the screen.
/// </summary>
public sealed record StartupSelection(string EntryId, string Token);

/// <summary>The engine's reply to a Safe-tier "Fix safe issues" dry-run plan (M6-5). <see cref="DryRun"/> comes from the engine.</summary>
public sealed record SafeFixPlanResult(
    bool DryRun,
    string ModeReason,
    bool ManagedPcBanner,
    bool HealthyPcRuleApplied,
    string Summary,
    IReadOnlyList<SafeFixItem> Recommended,
    PlanResult? Plan);

public sealed record ChangeRecord(string ChangeId, string EntryId, WireChangeState State, string Note, bool OtherAccount = false);

public sealed record RecoveryInfo(int InterruptedBatches, int Completed, int NeedsDecision, int Interrupted, int NotApplied, int Undetermined, string Summary);

public sealed record EngineStatus(bool DryRun, IReadOnlyList<ChangeRecord> Changes, bool Truncated, RecoveryInfo? Recovery = null, bool HasUnresolvedRecovery = false, int NeedsDecisionCount = 0);

public sealed record UndoOutcome(string ChangeId, WireUndoVerdict Verdict, bool DryRun, bool WorldChanged, WireChangeState State, string Explanation, string? Recommendation);

public sealed record RevertAllEntryOutcome(string ChangeId, string EntryId, WireUndoVerdict Verdict, bool WorldChanged, WireChangeState State, string Explanation, string? Recommendation);

public sealed record RevertAllOutcome(bool DryRun, bool AllClean, int RestoredCount, int AlreadyCleanCount, int SkippedOrUnchangedCount, int FailedCount, IReadOnlyList<RevertAllEntryOutcome> Items);

/// <summary>The engine cannot be used right now. <see cref="Code"/> is the engine's closed error code when it gave one (null: no engine, closed connection).</summary>
public sealed class EngineUnavailableException(ErrorCode? code, string message) : Exception(message)
{
    public ErrorCode? Code { get; } = code;
}

/// <summary>A plan or safe-fix reply claimed it was NOT a preview. A plan can never execute, so such a reply is refused instead of shown.</summary>
public sealed class EngineNotDryRunException() : Exception("The engine answered a preview request as if it were not a preview; the answer was refused.");

/// <summary>A real apply or undo was asked for, but the engine reports it is in preview (dry-run) mode, or its reply was a preview. Nothing was changed.</summary>
public sealed class EngineNotLiveException() : Exception("The engine is in preview (dry-run) mode, so nothing can be changed.");

/// <summary>
/// The app's only way to the engine: the approved pipe protocol (Revifox.Ipc client side). Nothing in the app can name a path, command or script.
/// Every plan method sends <c>PlanBatch</c> (or <c>PlanSafeFixes</c>), which the engine always plans in dry-run and never executes. The ONLY members that can
/// change this PC are <see cref="ApplyAsync"/> (<c>ApplyBatch</c>) and <see cref="UndoChangeAsync"/> (<c>UndoChange</c>); both check that the engine itself
/// reports live mode first, and leaving dry-run is an engine-side setting the app cannot change over the pipe.
/// </summary>
public interface IEngineClient : IDisposable
{
    EngineConnection Connection { get; }

    /// <summary>True when running in portable diagnosis-only mode where engine previews, fixes, and change history are disabled.</summary>
    bool IsDiagnosisOnly => false;

    Task<EngineStatus> GetStatusAsync(CancellationToken ct);

    /// <summary>
    /// The same status, for an explicit user click: the engine may be started first (Windows asks for permission), so earlier changes can be
    /// listed and undone after a restart. Default: only ask, never start.
    /// </summary>
    Task<EngineStatus> StartAndGetStatusAsync(CancellationToken ct) => GetStatusAsync(ct);

    /// <summary>Asks for a PLAN (<c>PlanBatch</c>: always dry-run, never executes, even when the engine is live). The batch id is used up by the plan.</summary>
    Task<PlanResult> PlanAsync(string batchId, IReadOnlyList<string> entryIds, IReadOnlyList<string> approvedEntryIds, CancellationToken ct);

    /// <summary>Asks the engine to select and PLAN Safe-tier fixes for the actionable measured metrics (spec §23 healthy-PC rule). Always a preview.</summary>
    Task<SafeFixPlanResult> PlanSafeFixesAsync(string batchId, IReadOnlyList<WireMetricKind> actionableMetrics, CancellationToken ct);

    /// <summary>
    /// Asks for a PLAN to turn off discovered startup items: one <c>PlanBatch</c> per selected item, each carrying the template id and its opaque token
    /// as a <c>StartupTarget</c>. The answer has exactly one entry per selected item, in request order. This default body is the refusal for clients that
    /// cannot reach an engine (portable mode): nothing is connected or sent.
    /// </summary>
    Task<PlanResult> PlanStartupAsync(string batchId, IReadOnlyList<StartupSelection> selection, CancellationToken ct) =>
        Task.FromException<PlanResult>(new EngineUnavailableException(ErrorCode.EngineUnavailable, "This engine cannot preview discovered startup items yet."));

    /// <summary>
    /// The ONE path that can change this PC: <c>ApplyBatch</c> with a fresh batch id (never a plan's id). Only when the engine reports live mode; a preview
    /// reply is refused with <see cref="EngineNotLiveException"/>. This default body is the refusal (portable, simulated, fixtures): nothing is sent.
    /// </summary>
    Task<PlanResult> ApplyAsync(string batchId, IReadOnlyList<EntryDigest> previewDigests, IReadOnlyList<string> approvedEntryIds, IReadOnlyList<string> acceptedWarningEntryIds, CancellationToken ct) =>
        Task.FromException<PlanResult>(new EngineNotLiveException());

    /// <summary>Undoes one journalled change by the engine's change id (<c>UndoChange</c>, never "restore anyway"). Only when the engine reports live mode. Default: refuse.</summary>
    Task<UndoOutcome> UndoChangeAsync(string changeId, CancellationToken ct) =>
        Task.FromException<UndoOutcome>(new EngineNotLiveException());

    /// <summary>Dry-run preview of reverting every eligible journalled change, newest first.</summary>
    Task<RevertAllOutcome> PlanRevertAllAsync(string requestId, CancellationToken ct) =>
        Task.FromException<RevertAllOutcome>(new EngineUnavailableException(ErrorCode.EngineUnavailable, "This engine does not support revert-all preview."));

    /// <summary>Reverts every eligible journalled change, newest first (live only when the engine reports live mode). Default: refuse.</summary>
    Task<RevertAllOutcome> RevertAllAsync(string requestId, CancellationToken ct) =>
        Task.FromException<RevertAllOutcome>(new EngineNotLiveException());

    /// <summary>Resolves a conflicted journalled change by keeping the system's current value. Only when live. Default: refuse.</summary>
    Task<UndoOutcome> KeepCurrentAsync(string changeId, CancellationToken ct) =>
        Task.FromException<UndoOutcome>(new EngineNotLiveException());
}

/// <summary>
/// Fixture-only: answers "what would undo do" from made-up data so the undo and conflict screens can be shown. Implemented by the simulated stand-in
/// ONLY, never by <see cref="IpcEngineClient"/>: the real undo path is <see cref="IEngineClient.UndoChangeAsync"/>.
/// </summary>
public interface IUndoDemo
{
    Task<UndoOutcome> UndoAsync(string changeId, bool restoreAnyway, CancellationToken ct);
}

/// <summary>
/// Enforces spec §11 portable diagnosis-only mode: when running outside a trusted Program Files install root,
/// no elevated engine is ever launched or contacted over IPC.
/// </summary>
public sealed class PortableDiagnosisOnlyEngineClient : IEngineClient
{
    public const string RefusalMessage = "Portable mode is diagnosis-only. Install Revifox with its installer to connect to the elevated engine.";

    public EngineConnection Connection => EngineConnection.Unavailable;

    public bool IsDiagnosisOnly => true;

    public Task<EngineStatus> GetStatusAsync(CancellationToken ct) =>
        Task.FromException<EngineStatus>(new EngineUnavailableException(null, RefusalMessage));

    public Task<PlanResult> PlanAsync(string batchId, IReadOnlyList<string> entryIds, IReadOnlyList<string> approvedEntryIds, CancellationToken ct) =>
        Task.FromException<PlanResult>(new EngineUnavailableException(null, RefusalMessage));

    public Task<SafeFixPlanResult> PlanSafeFixesAsync(string batchId, IReadOnlyList<WireMetricKind> actionableMetrics, CancellationToken ct) =>
        Task.FromException<SafeFixPlanResult>(new EngineUnavailableException(null, RefusalMessage));

    public void Dispose() { }
}

/// <summary>
/// Enforces scan-and-diagnose-only mode in private diagnosis-only builds: never launches or contacts the elevated engine,
/// even when installed under Program Files.
/// </summary>
public sealed class PrivateDiagnosisOnlyEngineClient : IEngineClient
{
    public const string RefusalMessage = "This build is scan-and-diagnose only. Making changes is disabled and the elevated engine is not used.";

    public EngineConnection Connection => EngineConnection.Unavailable;

    public Task<EngineStatus> GetStatusAsync(CancellationToken ct) =>
        Task.FromException<EngineStatus>(new EngineUnavailableException(null, RefusalMessage));

    public Task<PlanResult> PlanAsync(string batchId, IReadOnlyList<string> entryIds, IReadOnlyList<string> approvedEntryIds, CancellationToken ct) =>
        Task.FromException<PlanResult>(new EngineUnavailableException(null, RefusalMessage));

    public Task<SafeFixPlanResult> PlanSafeFixesAsync(string batchId, IReadOnlyList<WireMetricKind> actionableMetrics, CancellationToken ct) =>
        Task.FromException<SafeFixPlanResult>(new EngineUnavailableException(null, RefusalMessage));

    public void Dispose() { }
}

/// <summary>
/// Builds the interactive UAC launch configuration for the packaged <c>Revifox.Engine.Host.exe</c> from an installed
/// Program Files folder only (spec §9/§11, threats T1/T3/T18). Refuses portable folders, reparse points, and never passes
/// any live-mutation CLI argument (dry-run is strictly enforced by the engine host).
/// </summary>
public static class InstalledEngineLauncher
{
    public static bool TryBuildLaunchStartInfo(
        string? appExecutablePath,
        string pipeName,
        out ProcessStartInfo? startInfo,
        out string reason,
        IReadOnlyList<string>? trustedInstallRoots = null,
        Func<string, string?>? verifyInstallDirectory = null)
    {
        startInfo = null;

        if (AppPaths.DetectRuntimeMode(appExecutablePath, trustedInstallRoots) != RuntimeMode.Installed)
        {
            reason = PortableDiagnosisOnlyEngineClient.RefusalMessage;
            return false;
        }

        if (string.IsNullOrWhiteSpace(pipeName) || pipeName.Any(char.IsWhiteSpace) || pipeName.Any(char.IsControl))
        {
            reason = "Invalid IPC pipe name.";
            return false;
        }

        if (!TryResolveEngineHost(appExecutablePath, out var engineHostPath, out var installDir, out reason, trustedInstallRoots, verifyInstallDirectory)) return false;

        var sid = WindowsIdentity.GetCurrent().User?.Value;
        if (string.IsNullOrEmpty(sid))
        {
            reason = "Unable to resolve current user SID.";
            return false;
        }

        using var self = Process.GetCurrentProcess();
        startInfo = new ProcessStartInfo
        {
            FileName = engineHostPath,
            Arguments = $"--ipc-session --pipe {pipeName} --user-sid {sid} --session-id {self.SessionId}",
            UseShellExecute = true,
            Verb = "runas", // Interactive UAC elevation per session (spec §9, T1, T18).
            WorkingDirectory = installDir,
        };
        return true;
    }

    /// <summary>
    /// The installed <c>Revifox.Engine.Host.exe</c> next to the app, only from the trusted install root, only without reparse points, and only while
    /// no standard user could have changed or replaced that folder. Checked before every elevation prompt.
    /// </summary>
    public static bool TryResolveEngineHost(string? appExecutablePath, out string engineHostPath, out string installDir, out string reason, IReadOnlyList<string>? trustedInstallRoots = null, Func<string, string?>? verifyInstallDirectory = null)
    {
        engineHostPath = installDir = reason = "";
        if (AppPaths.DetectRuntimeMode(appExecutablePath, trustedInstallRoots) != RuntimeMode.Installed)
        {
            reason = PortableDiagnosisOnlyEngineClient.RefusalMessage;
            return false;
        }

        installDir = Path.GetDirectoryName(Path.GetFullPath(appExecutablePath!))!;
        engineHostPath = Path.Combine(installDir, AppPaths.EngineHostExeName);
        if (!AppPaths.IsPathUnderRoot(engineHostPath, installDir)
            || !DirectoryAclGuard.VerifyNoReparsePointsInPath(engineHostPath).IsCompliant
            || !File.Exists(engineHostPath))
        {
            reason = "Installed engine host binary was not found or failed path/reparse verification.";
            return false;
        }
        if ((verifyInstallDirectory ?? (dir => InstallDestinationPolicy.Check(dir)))(installDir) is { } unsafeFolder)
        {
            reason = unsafeFolder;
            return false;
        }
        return true;
    }
}

/// <summary>What became of one run of the elevated opt-in verb. The engine's status, not this, decides what the screen calls the mode.</summary>
public enum ElevatedVerbOutcome { Succeeded, Cancelled, Failed, Unavailable }

/// <summary>
/// Runs <c>Revifox.Engine.Host.exe --set-apply-optin on|off --user-confirmed</c> elevated. The UAC prompt is the user's confirmation; the app never writes
/// or remembers the opt-in itself (the admin-only flag file is the engine's, and the engine's status is the only authority on the effective mode).
/// </summary>
public interface IElevatedHostVerb
{
    Task<ElevatedVerbOutcome> SetApplyOptInAsync(bool on, CancellationToken ct);
}

/// <summary>The real verb: ShellExecute "runas" on the installed engine host (same path checks as the IPC launch). Fixed arguments only.</summary>
public sealed class InstalledApplyOptInVerb(string? appExecutablePath) : IElevatedHostVerb
{
    private const int ErrorCancelled = 1223;

    public async Task<ElevatedVerbOutcome> SetApplyOptInAsync(bool on, CancellationToken ct)
    {
        if (!InstalledEngineLauncher.TryResolveEngineHost(appExecutablePath, out var exe, out var dir, out _)) return ElevatedVerbOutcome.Unavailable;
        var psi = new ProcessStartInfo
        {
            FileName = exe,
            Arguments = on ? "--set-apply-optin on --user-confirmed" : "--set-apply-optin off --user-confirmed",
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = dir,
        };
        try
        {
            using var p = Process.Start(psi);
            if (p is null) return ElevatedVerbOutcome.Failed;
            await p.WaitForExitAsync(ct).ConfigureAwait(false);
            return p.ExitCode == 0 ? ElevatedVerbOutcome.Succeeded : ElevatedVerbOutcome.Failed;
        }
        catch (Win32Exception e) when (e.NativeErrorCode == ErrorCancelled) { return ElevatedVerbOutcome.Cancelled; }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException or IOException) { return ElevatedVerbOutcome.Failed; }
    }
}

/// <summary>Speaks the approved protocol over a connected duplex stream; a new connection is made on demand and dropped after a failure.</summary>
public sealed class IpcEngineClient : IEngineClient
{
    private readonly Func<CancellationToken, Task<Stream>> _connectPassive;
    private readonly Func<CancellationToken, Task<Stream>> _connectForPreview;
    private IpcClientSession? _session;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private EngineConnection _connection = EngineConnection.Unavailable;

    public IpcEngineClient(Func<CancellationToken, Task<Stream>> connect)
        : this(connect, connect) { }

    public IpcEngineClient(
        Func<CancellationToken, Task<Stream>> connectPassive,
        Func<CancellationToken, Task<Stream>> connectForPreview)
    {
        _connectPassive = connectPassive ?? throw new ArgumentNullException(nameof(connectPassive));
        _connectForPreview = connectForPreview ?? throw new ArgumentNullException(nameof(connectForPreview));
    }

    public EngineConnection Connection => _connection;

    public Task<EngineStatus> GetStatusAsync(CancellationToken ct) => Status(_connectPassive, ct);

    public Task<EngineStatus> StartAndGetStatusAsync(CancellationToken ct) => Status(_connectForPreview, ct);

    private Task<EngineStatus> Status(Func<CancellationToken, Task<Stream>> connect, CancellationToken ct) => Run(connect, async s =>
    {
        var r = await s.GetStatusAsync(null, ct).ConfigureAwait(false);
        var recovery = r.Recovery is { } rec
            ? new RecoveryInfo(rec.InterruptedBatches, rec.Completed, rec.NeedsDecision, rec.Interrupted, rec.NotApplied, rec.Undetermined, rec.Summary)
            : null;
        return new EngineStatus(
            r.DryRun,
            [.. r.Changes.Select(c => new ChangeRecord(c.ChangeId, c.EntryId, c.State, c.Note, c.OtherAccount))],
            r.Truncated,
            recovery,
            r.HasUnresolvedRecovery,
            r.NeedsDecisionCount);
    }, ct);

    // PlanBatch: the engine plans it in dry-run whatever its mode and never executes it. A reply claiming otherwise is refused, not shown.
    public Task<PlanResult> PlanAsync(string batchId, IReadOnlyList<string> entryIds, IReadOnlyList<string> approvedEntryIds, CancellationToken ct) => Run(_connectForPreview, async s =>
    {
        var r = await s.PlanBatchAsync(new ApplyBatchBody { BatchId = batchId, EntryIds = entryIds, ApprovedEntryIds = approvedEntryIds, Parameters = [] }, ct).ConfigureAwait(false);
        if (!r.DryRun) throw new EngineNotDryRunException();
        return Map(r);
    }, ct);

    /// <summary>The only ApplyBatch in the app. Asks the engine's mode first; sends nothing unless it is live, and refuses a reply that says it was a preview.</summary>
    public Task<PlanResult> ApplyAsync(string batchId, IReadOnlyList<EntryDigest> previewDigests, IReadOnlyList<string> approvedEntryIds, IReadOnlyList<string> acceptedWarningEntryIds, CancellationToken ct) => Run(_connectForPreview, async s =>
    {
        var status = await s.GetStatusAsync(null, ct).ConfigureAwait(false);
        if (status.DryRun) throw new EngineNotLiveException();
        var r = await s.ApplyBatchAsync(new ApplyBatchBody { BatchId = batchId, EntryIds = [.. previewDigests.Select(d => d.EntryId)], PreviewDigests = previewDigests, ApprovedEntryIds = approvedEntryIds, AcceptedWarningEntryIds = acceptedWarningEntryIds, Parameters = [] }, ct).ConfigureAwait(false);
        if (r.DryRun) throw new EngineNotLiveException();
        return Map(r);
    }, ct);

    /// <summary>The only UndoChange in the app: the engine's journalled id, never "restore anyway". Sends nothing unless the engine reports live mode.</summary>
    public Task<UndoOutcome> UndoChangeAsync(string changeId, CancellationToken ct) => Run(_connectForPreview, async s =>
    {
        var status = await s.GetStatusAsync(null, ct).ConfigureAwait(false);
        if (status.DryRun) throw new EngineNotLiveException();
        var r = await s.UndoChangeAsync(new UndoChangeBody { ChangeId = changeId, RestoreAnyway = false }, ct).ConfigureAwait(false);
        if (r.DryRun) throw new EngineNotLiveException();
        return new UndoOutcome(r.ChangeId, r.Verdict, r.DryRun, r.WorldChanged, r.State, r.Explanation, r.Recommendation);
    }, ct);

    /// <summary>Previews reverting every eligible journalled change in forced dry-run.</summary>
    public Task<RevertAllOutcome> PlanRevertAllAsync(string requestId, CancellationToken ct) => Run(_connectForPreview, async s =>
    {
        var r = await s.PlanRevertAllAsync(new RevertAllBody { RequestId = requestId }, ct).ConfigureAwait(false);
        if (!r.DryRun) throw new EngineNotDryRunException();
        return Map(r);
    }, ct);

    /// <summary>Reverts every eligible journalled change (live only when the engine reports live mode).</summary>
    public Task<RevertAllOutcome> RevertAllAsync(string requestId, CancellationToken ct) => Run(_connectForPreview, async s =>
    {
        var status = await s.GetStatusAsync(null, ct).ConfigureAwait(false);
        if (status.DryRun) throw new EngineNotLiveException();
        var r = await s.RevertAllAsync(new RevertAllBody { RequestId = requestId }, ct).ConfigureAwait(false);
        if (r.DryRun) throw new EngineNotLiveException();
        return Map(r);
    }, ct);

    /// <summary>Resolves a conflicted journalled change by keeping the system's current value.</summary>
    public Task<UndoOutcome> KeepCurrentAsync(string changeId, CancellationToken ct) => Run(_connectForPreview, async s =>
    {
        var status = await s.GetStatusAsync(null, ct).ConfigureAwait(false);
        if (status.DryRun) throw new EngineNotLiveException();
        var r = await s.KeepCurrentAsync(new KeepCurrentBody { ChangeId = changeId }, ct).ConfigureAwait(false);
        if (r.DryRun) throw new EngineNotLiveException();
        return new UndoOutcome(r.ChangeId, r.Verdict, r.DryRun, r.WorldChanged, r.State, r.Explanation, r.Recommendation);
    }, ct);

    private static RevertAllOutcome Map(RevertAllReply r) => new(
        r.DryRun,
        r.AllClean,
        r.RestoredCount,
        r.AlreadyCleanCount,
        r.SkippedOrUnchangedCount,
        r.FailedCount,
        [.. r.Items.Select(i => new RevertAllEntryOutcome(i.ChangeId, i.EntryId, i.Verdict, i.WorldChanged, i.State, i.Explanation, i.Recommendation))]);

    private static PlanEntry Map(EntryResult e) => new(e.EntryId, e.Disposition, e.Reason,
        [.. e.Changes.Select(c => new PlanChange(c.Description, c.Current, c.Target, c.Note, c.ChangeId, c.State))], e.Tier, e.Reversibility, e.Digest, e.Untested, e.OutOfSupport);

    private static PlanResult Map(ApplyBatchReply r) => new(r.DryRun, r.ModeReason, [.. r.Entries.Select(Map)], r.PreflightIssues, r.Halted, r.HaltReason);

    // Preview only (PlanBatch). The token is opaque to the app; the engine resolves it against its own Run-key list.
    public Task<PlanResult> PlanStartupAsync(string batchId, IReadOnlyList<StartupSelection> selection, CancellationToken ct) => Run(_connectForPreview, async s =>
    {
        // One batch per item: every item shares the one template entry id, and a batch may bind each entry id to only one token.
        var replies = new List<ApplyBatchReply>();
        for (var i = 0; i < selection.Count; i++)
        {
            var x = selection[i];
            var r = await s.PlanBatchAsync(new ApplyBatchBody
            {
                BatchId = $"{batchId}-{i}", EntryIds = [x.EntryId], ApprovedEntryIds = [x.EntryId], Parameters = [],
                StartupTargets = [new StartupTarget { EntryId = x.EntryId, Token = x.Token }],
            }, ct).ConfigureAwait(false);
            if (!r.DryRun) throw new EngineNotDryRunException();
            // The screen maps answer n to item n's title; anything but one entry per item would put a wrong name on a line.
            if (r.Entries.Count != 1) throw new EngineUnavailableException(null, "The engine answered a startup preview with an unexpected number of entries.");
            replies.Add(r);
        }
        return new PlanResult(true, replies.Count > 0 ? replies[0].ModeReason : "",
            [.. replies.Select(r => Map(r.Entries[0]))],
            [.. replies.SelectMany(r => r.PreflightIssues).Distinct(StringComparer.Ordinal)], replies.Any(r => r.Halted), replies.FirstOrDefault(r => r.HaltReason is not null)?.HaltReason);
    }, ct);

    public Task<SafeFixPlanResult> PlanSafeFixesAsync(string batchId, IReadOnlyList<WireMetricKind> actionableMetrics, CancellationToken ct) => Run(_connectForPreview, async s =>
    {
        var r = await s.PlanSafeFixesAsync(new PlanSafeFixesBody { BatchId = batchId, ActionableMetrics = actionableMetrics }, ct).ConfigureAwait(false);
        if (!r.DryRun || (r.Plan is not null && !r.Plan.DryRun)) throw new EngineNotDryRunException();
        PlanResult? plan = r.Plan is null ? null : Map(r.Plan);
        return new SafeFixPlanResult(
            r.DryRun, r.ModeReason, r.ManagedPcBanner, r.HealthyPcRuleApplied, r.Summary,
            [.. r.Recommended.Select(c => new SafeFixItem(c.EntryId, c.Title, c.Explanation))],
            plan);
    }, ct);

    private async Task<T> Run<T>(Func<CancellationToken, Task<Stream>> connector, Func<IpcClientSession, Task<T>> action, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            try
            {
                _session ??= await IpcClientSession.ConnectAsync(await connector(ct).ConfigureAwait(false), ct).ConfigureAwait(false);
                var result = await action(_session).ConfigureAwait(false);
                _connection = EngineConnection.Connected;
                return result;
            }
            catch (IpcClientException e)
            {
                Drop();
                throw new EngineUnavailableException(e.Code, "The engine refused the request or closed the connection.");
            }
            catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException or ObjectDisposedException or Win32Exception)
            {
                Drop();
                throw new EngineUnavailableException(null, "The engine is not running.");
            }
        }
        finally { _gate.Release(); }
    }

    private void Drop()
    {
        _connection = EngineConnection.Unavailable;
        _session?.Dispose();
        _session = null;
    }

    public void Dispose() { Drop(); _gate.Dispose(); }
}

/// <summary>Wraps a launched engine process handle so the PID stays pinned (never reused by Windows) until the IPC connection closes.</summary>
public sealed class LaunchedProcessHandle(int processId, Func<bool> hasExited, Action? dispose = null) : IDisposable
{
    public int ProcessId { get; } = processId;
    public bool HasExited => hasExited();
    public void Dispose() => dispose?.Invoke();

    public static LaunchedProcessHandle FromProcess(Process process)
    {
        ArgumentNullException.ThrowIfNull(process);
        return new LaunchedProcessHandle(
            process.Id,
            () =>
            {
                try { return process.HasExited; }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { return true; }
            },
            process.Dispose);
    }
}

/// <summary>Holds the launched engine process handle alongside the pipe stream so PID reuse cannot occur while connected.</summary>
internal sealed class OwnedPipeStream(Stream inner, IDisposable owner) : Stream
{
    public override bool CanRead => inner.CanRead;
    public override bool CanSeek => inner.CanSeek;
    public override bool CanWrite => inner.CanWrite;
    public override long Length => inner.Length;
    public override long Position { get => inner.Position; set => inner.Position = value; }
    public override void Flush() => inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
    public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => inner.ReadAsync(buffer, cancellationToken);
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => inner.ReadAsync(buffer, offset, count, cancellationToken);
    public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
    public override void SetLength(long value) => inner.SetLength(value);
    public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => inner.WriteAsync(buffer, offset, count, cancellationToken);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
            owner.Dispose();
        }
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        await inner.DisposeAsync().ConfigureAwait(false);
        owner.Dispose();
        await base.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>Opens the named pipe to the engine and checks WHO is on the other end before a byte is sent (H2 + M1).</summary>
public static class EnginePipe
{
    /// <summary>Generates an unpredictable 128-bit per-launch pipe name so same-user processes cannot pre-create or squat the pipe (M1).</summary>
    public static string GenerateSessionPipeName() =>
        "Revifox.Engine." + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    /// <summary>Returns an explicit test pipe override if set in debug/test runs, otherwise a fresh unpredictable per-launch pipe name.</summary>
    public static string DefaultName() =>
        Environment.GetEnvironmentVariable("REVIFOX_ENGINE_PIPE") is { Length: > 0 } name ? name : GenerateSessionPipeName();

    /// <summary>Connects with Identification impersonation only (the server may learn who we are, never act as us) and verifies the server process.</summary>
    public static async Task<Stream> ConnectAsync(string pipeName, TimeSpan timeout, IServerIdentityCheck check, CancellationToken ct)
    {
        var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            await pipe.ConnectAsync(cts.Token).ConfigureAwait(false);
            if (!check.IsExpectedServer(pipe)) throw new UnauthorizedAccessException("The pipe server is not the expected elevated engine process.");
            return pipe;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            pipe.Dispose();
            throw new TimeoutException("No engine answered on the pipe.");
        }
        catch
        {
            pipe.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Launches the installed <c>Revifox.Engine.Host.exe</c> via <see cref="InstalledEngineLauncher"/> (interactive UAC <c>Verb = "runas"</c>)
    /// on a fresh unpredictable per-launch pipe name, binds the connection strictly to the launched process PID via
    /// <see cref="LaunchedEngineIdentityCheck"/> (fixing H2 over-the-shoulder UAC for standard users AND M1 pipe squatting),
    /// and retains the process handle until the returned stream is disposed.
    /// Never connects to an unlaunched or pre-existing pipe.
    /// </summary>
    public static async Task<Stream> LaunchAndConnectAsync(
        string? appExecutablePath,
        TimeSpan launchWaitTimeout,
        CancellationToken ct,
        string? pipeNameOverride = null,
        Func<ProcessStartInfo, LaunchedProcessHandle?>? startProcess = null,
        Func<LaunchedProcessHandle, string, IServerIdentityCheck>? createIdentityCheck = null,
        IReadOnlyList<string>? trustedInstallRoots = null,
        Func<string, string?>? verifyInstallDirectory = null)
    {
        var pipeName = string.IsNullOrWhiteSpace(pipeNameOverride) ? GenerateSessionPipeName() : pipeNameOverride;
        if (!InstalledEngineLauncher.TryBuildLaunchStartInfo(appExecutablePath, pipeName, out var psi, out var reason, trustedInstallRoots, verifyInstallDirectory) || psi is null)
            throw new UnauthorizedAccessException(reason);

        var launched = (startProcess ?? StartElevatedProcessHandle)(psi);
        if (launched is null)
            throw new UnauthorizedAccessException("Elevated engine launch was cancelled or could not be started.");

        var check = createIdentityCheck?.Invoke(launched, psi.FileName)
            ?? new LaunchedEngineIdentityCheck(launched.ProcessId, () => launched.HasExited, psi.FileName);

        try
        {
            var deadline = DateTimeOffset.UtcNow + launchWaitTimeout;
            Exception? lastError = null;
            while (DateTimeOffset.UtcNow < deadline && !ct.IsCancellationRequested)
            {
                if (launched.HasExited)
                    throw new UnauthorizedAccessException("The elevated engine process exited before accepting the IPC connection.");

                var remaining = deadline - DateTimeOffset.UtcNow;
                var attemptTimeout = remaining < TimeSpan.FromMilliseconds(500) ? remaining : TimeSpan.FromMilliseconds(500);
                if (attemptTimeout <= TimeSpan.Zero) break;

                try
                {
                    var pipe = await ConnectAsync(pipeName, attemptTimeout, check, ct).ConfigureAwait(false);
                    return new OwnedPipeStream(pipe, launched);
                }
                catch (Exception ex) when (ex is TimeoutException or IOException)
                {
                    lastError = ex;
                    await Task.Delay(150, ct).ConfigureAwait(false);
                }
            }

            launched.Dispose();
            throw lastError ?? new TimeoutException("Timed out waiting for the elevated engine to answer on the pipe.");
        }
        catch
        {
            launched.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Compatibility wrapper for existing callers/tests: connects to an explicit pipe name or launches the installed engine host.
    /// Production code uses <see cref="LaunchAndConnectAsync"/> so no pre-existing unlaunched pipe is ever trusted.
    /// </summary>
    public static async Task<Stream> ConnectOrLaunchAsync(
        string? appExecutablePath,
        string pipeName,
        TimeSpan initialConnectTimeout,
        TimeSpan launchWaitTimeout,
        IServerIdentityCheck check,
        CancellationToken ct,
        Func<ProcessStartInfo, bool>? startProcess = null,
        IReadOnlyList<string>? trustedInstallRoots = null,
        Func<string, string?>? verifyInstallDirectory = null)
    {
        try
        {
            return await ConnectAsync(pipeName, initialConnectTimeout, check, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException)
        {
            // No engine listening yet: proceed to interactive UAC launch from installed Program Files root.
        }

        if (!InstalledEngineLauncher.TryBuildLaunchStartInfo(appExecutablePath, pipeName, out var psi, out var reason, trustedInstallRoots, verifyInstallDirectory) || psi is null)
            throw new UnauthorizedAccessException(reason);

        var launched = (startProcess ?? StartElevatedProcess)(psi);
        if (!launched)
            throw new UnauthorizedAccessException("Elevated engine launch was cancelled or could not be started.");

        var deadline = DateTimeOffset.UtcNow + launchWaitTimeout;
        Exception? lastError = null;
        while (DateTimeOffset.UtcNow < deadline && !ct.IsCancellationRequested)
        {
            var remaining = deadline - DateTimeOffset.UtcNow;
            var attemptTimeout = remaining < TimeSpan.FromMilliseconds(600) ? remaining : TimeSpan.FromMilliseconds(600);
            if (attemptTimeout <= TimeSpan.Zero) break;

            try
            {
                return await ConnectAsync(pipeName, attemptTimeout, check, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is TimeoutException or IOException)
            {
                lastError = ex;
                await Task.Delay(200, ct).ConfigureAwait(false);
            }
        }

        throw lastError ?? new TimeoutException("Timed out waiting for the elevated engine to answer on the pipe.");
    }

    private static LaunchedProcessHandle? StartElevatedProcessHandle(ProcessStartInfo psi)
    {
        try
        {
            var proc = Process.Start(psi);
            return proc is null ? null : LaunchedProcessHandle.FromProcess(proc);
        }
        catch (Win32Exception)
        {
            // Includes ERROR_CANCELLED (1223) when the user declines the UAC prompt.
            return null;
        }
    }

    private static bool StartElevatedProcess(ProcessStartInfo psi)
    {
        try
        {
            using var proc = Process.Start(psi);
            return proc is not null;
        }
        catch (Win32Exception)
        {
            // Includes ERROR_CANCELLED (1223) when the user declines the UAC prompt.
            return false;
        }
    }
}

/// <summary>Decides whether the process at the other end of a connected pipe is acceptable. Fail closed: anything unreadable is "no".</summary>
public interface IServerIdentityCheck
{
    bool IsExpectedServer(NamedPipeClientStream connected);
}

/// <summary>
/// Production engine server verification (H2 + M1):
/// <list type="number">
///   <item>Requires <c>GetNamedPipeServerProcessId</c> to match the exact PID of the <c>Revifox.Engine.Host.exe</c> process this UI
///   just launched via UAC <c>runas</c>, while that process handle is still alive (preventing PID reuse and same-user pipe squatting).</item>
///   <item>Verifies Windows session isolation (<c>ProcessIdToSessionId</c> equals the UI's session).</item>
///   <item>When the UI can open the server process (<c>PROCESS_QUERY_LIMITED_INFORMATION</c>, e.g., same-account split-token UAC),
///   additionally verifies that the image path equals the expected installed <c>Revifox.Engine.Host.exe</c> and that the token is elevated.</item>
///   <item>When <c>OpenProcess</c> returns <c>ERROR_ACCESS_DENIED</c> (standard-user over-the-shoulder UAC where the engine runs under
///   a separate administrator account), trusts the bound launched-process PID on the unpredictable per-launch pipe.</item>
/// </list>
/// </summary>
public sealed partial class LaunchedEngineIdentityCheck(
    int expectedPid,
    Func<bool> expectedProcessHasExited,
    string? expectedImagePath = null,
    bool requireElevatedWhenReadable = true) : IServerIdentityCheck
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;
    private const int TokenElevation = 20;
    private const int ErrorAccessDenied = 5;

    public bool IsExpectedServer(NamedPipeClientStream connected)
    {
        try
        {
            if (expectedPid <= 0 || expectedProcessHasExited()) return false;
            if (!GetNamedPipeServerProcessId(connected.SafePipeHandle, out var serverPid) || serverPid == 0) return false;
            if (serverPid != (uint)expectedPid) return false;
            if (expectedProcessHasExited()) return false;

            using var self = Process.GetCurrentProcess();
            if (ProcessIdToSessionId(serverPid, out var serverSession) && serverSession != (uint)self.SessionId)
                return false;

            var proc = OpenProcess(ProcessQueryLimitedInformation, false, serverPid);
            if (proc == IntPtr.Zero)
            {
                // Standard-user over-the-shoulder UAC: Windows refuses OpenProcess on another admin account's elevated process.
                // Trust is already anchored by our ShellExecute("runas") launch of the verified install path + 128-bit random pipe + live PID match.
                return Marshal.GetLastWin32Error() == ErrorAccessDenied && !expectedProcessHasExited();
            }

            try
            {
                if (!string.IsNullOrWhiteSpace(expectedImagePath))
                {
                    var actualPath = QueryImagePath(proc);
                    if (actualPath is null || !string.Equals(Path.GetFullPath(actualPath), Path.GetFullPath(expectedImagePath), StringComparison.OrdinalIgnoreCase))
                        return false;
                }

                if (requireElevatedWhenReadable)
                {
                    if (OpenProcessToken(proc, TokenQuery, out var token))
                    {
                        try
                        {
                            if (!IsTokenElevated(token)) return false;
                        }
                        finally { CloseHandle(token); }
                    }
                    else if (Marshal.GetLastWin32Error() != ErrorAccessDenied)
                    {
                        return false;
                    }
                }

                return !expectedProcessHasExited();
            }
            finally { CloseHandle(proc); }
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException or ArgumentException or IOException)
        {
            return false;
        }
    }

    private static string? QueryImagePath(IntPtr processHandle)
    {
        var buffer = new char[1024];
        var size = (uint)buffer.Length;
        return QueryFullProcessImageNameW(processHandle, 0, buffer, ref size) && size > 0
            ? new string(buffer, 0, (int)size)
            : null;
    }

    private static bool IsTokenElevated(IntPtr token)
    {
        var elevated = 0u;
        return GetTokenInformation(token, TokenElevation, ref elevated, sizeof(uint), out _) && elevated != 0;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, [Out] char[] lpExeName, ref uint lpdwSize);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(IntPtr token, int infoClass, ref uint tokenInformation, uint length, out uint needed);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);
}

/// <summary>Legacy same-user/same-session check retained for low-level pipe tests; production uses <see cref="LaunchedEngineIdentityCheck"/>.</summary>
public sealed partial class SameUserSameSessionCheck : IServerIdentityCheck
{
    private const uint ProcessQueryLimitedInformation = 0x1000, TokenQuery = 0x8;
    private const int TokenUser = 1;

    public bool IsExpectedServer(NamedPipeClientStream connected)
    {
        try
        {
            if (!GetNamedPipeServerProcessId(connected.SafePipeHandle, out var pid) || pid == 0) return false;
            using var self = System.Diagnostics.Process.GetCurrentProcess();
            if (!ProcessIdToSessionId(pid, out var serverSession) || serverSession != (uint)self.SessionId) return false;
            return UserSidOf(pid) is { } server && string.Equals(server, WindowsIdentity.GetCurrent().User!.Value, StringComparison.Ordinal);
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException or ArgumentException or IOException)
        {
            return false;
        }
    }

    private static string? UserSidOf(uint pid)
    {
        var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process == IntPtr.Zero) return null;
        try
        {
            if (!OpenProcessToken(process, TokenQuery, out var token)) return null;
            try
            {
                GetTokenInformation(token, TokenUser, IntPtr.Zero, 0, out var needed);
                var buffer = Marshal.AllocHGlobal((int)needed);
                try
                {
                    if (!GetTokenInformation(token, TokenUser, buffer, needed, out _)) return null;
                    return new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value;
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(process); }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(IntPtr token, int infoClass, IntPtr info, uint length, out uint needed);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);
}
