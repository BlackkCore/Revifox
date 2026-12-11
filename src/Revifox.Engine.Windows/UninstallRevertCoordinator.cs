using System.Xml;
using System.Xml.Linq;
using Revifox.Windows.Security;

namespace Revifox.Engine.Windows;

public sealed record UninstallRevertSummary(
    bool ExecutedLive,
    bool AllRevertedCleanly,
    int TotalJournaledChanges,
    int RevertedOrAlreadyCleanCount,
    IReadOnlyList<string> LeftUnchangedReasons,
    string StatusMessage,
    bool PreserveJournalAndDecoder = false,
    int OtherAccountOrPendingRecoveryCount = 0);

/// <summary>
/// Coordinates the / / "Revert all changes first" uninstall workflow using
/// catalog-independent <see cref="Recovery.RunClassifiedUnderHeldWriter"/> and <see cref="UndoService.RevertForUninstall"/>.
/// Preserves dry-run default unless explicitly opted in, fails closed on tampered or unsupported-decoder journals,
/// never forces conflict overwrites, and keeps authenticated journal records and the last trusted recovery decoder
/// whenever unresolved, conflicted, pending-recovery, or other-account records remain.
/// </summary>
public static class UninstallRevertCoordinator
{
    public static UninstallRevertSummary Execute(
        ChangeJournal journal,
        ISystemAdapter adapter,
        ITargetEnumerator targets,
        IDependencyProbe? dependencies = null,
        bool dryRun = true,
        bool userConfirmedRevert = false,
        UndoDependencyGraph? dependencyGraph = null)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(adapter);
        ArgumentNullException.ThrowIfNull(targets);

        // A live revert holds the journal's writer lock, like every other change: never next to a session that is applying or undoing.
        using var writer = userConfirmedRevert && !dryRun ? journal.TryAcquireWriter() : null;
        if (userConfirmedRevert && !dryRun && writer is null)
            return new UninstallRevertSummary(false, false, 0, 0, [], "Another Revifox session is changing this PC, so nothing was reverted.", PreserveJournalAndDecoder: true);

        // Fail closed immediately if journal integrity check or decoder version check fails.
        journal.Recheck();
        journal.EnsureIntact();

        if (!userConfirmedRevert)
        {
            var allRows = journal.Changes();
            var pendingCount = allRows.Count(r => r.State is ChangeState.Verified or ChangeState.Conflict);
            var pendingOrOther = allRows.Count(r => ChangeStates.NeedsRecovery(r.State) || (r.State is ChangeState.Verified or ChangeState.Conflict && ChangeOwner.IsAnotherAccounts(r, adapter)));
            return new UninstallRevertSummary(
                ExecutedLive: false,
                AllRevertedCleanly: pendingCount == 0 && pendingOrOther == 0,
                TotalJournaledChanges: pendingCount,
                RevertedOrAlreadyCleanCount: 0,
                LeftUnchangedReasons: [],
                StatusMessage: pendingCount == 0 && pendingOrOther == 0
                    ? "No applied changes to revert before uninstall."
                    : $"Skipped revert because user did not opt in ({pendingCount} change(s) left as-is).",
                PreserveJournalAndDecoder: pendingCount > 0 || pendingOrOther > 0,
                OtherAccountOrPendingRecoveryCount: pendingOrOther);
        }

        // reconcile interrupted Apply/Undo records catalog-independently before reverting (live mode only).
        if (!dryRun)
        {
            var rec = Recovery.RunClassifiedUnderHeldWriter(journal, adapter);
            if (rec.Status is JournalRecoveryStatus.Corrupt or JournalRecoveryStatus.UnsupportedDecoder)
                throw new JournalTamperedException(rec.Reason);
        }

        var undo = new UndoService(journal, adapter, targets: targets, dependencies: dependencies);
        var report = undo.RevertForUninstall(dryRun: dryRun, dependencyGraph: dependencyGraph);
        var cleanCount = report.Results.Count - report.LeftAsIs.Count;
        var remainingRows = journal.Changes();
        var unresolvedOrOther = remainingRows.Count(r =>
            ChangeStates.NeedsRecovery(r.State)
            || (r.State is ChangeState.Verified or ChangeState.Conflict && ChangeOwner.IsAnotherAccounts(r, adapter)));
        var allClean = report.Clean && unresolvedOrOther == 0;
        var preserve = !allClean || dryRun;

        var summaryMsg = dryRun
            ? $"Uninstall revert preview: {cleanCount} of {report.Results.Count} change(s) can be cleanly reverted; {report.LeftAsIs.Count} would remain unchanged."
            : allClean
                ? $"Reverted all {report.Results.Count} tracked change(s) cleanly before uninstall."
                : $"Reverted {cleanCount} of {report.Results.Count} change(s); {report.LeftAsIs.Count} remained unchanged and {unresolvedOrOther} pending/other-account record(s) require preserving journal and decoder.";

        return new UninstallRevertSummary(
            ExecutedLive: !dryRun,
            AllRevertedCleanly: allClean,
            TotalJournaledChanges: report.Results.Count,
            RevertedOrAlreadyCleanCount: cleanCount,
            LeftUnchangedReasons: report.LeftAsIs,
            StatusMessage: summaryMsg,
            PreserveJournalAndDecoder: preserve,
            OtherAccountOrPendingRecoveryCount: unresolvedOrOther);
    }
}
