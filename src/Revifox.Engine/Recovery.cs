using Revifox.Catalog;

namespace Revifox.Engine;

/// <summary>Distinct top-level recovery outcomes required.</summary>
public enum JournalRecoveryStatus
{
    NothingPending,
    Recovered,
    Busy,
    Corrupt,
    UnsupportedDecoder,
}

public sealed record ClassifiedRecoveryResult(JournalRecoveryStatus Status, RecoveryReport? Report, string Reason);

public sealed record RecoveredChange(string ChangeId, string EntryId, ChangeState From, ChangeState To, string Reason);

/// <summary>
/// What a recovery pass found. Counts cover the INTERRUPTED batches only (batches that had a change still in flight when the engine
/// started): <see cref="Completed"/> = Verified, <see cref="NeedsDecision"/> = Conflict + VerifyFailed (the user decides),
/// <see cref="Interrupted"/> = still Planned (never resumed automatically: ask the user), <see cref="NotApplied"/> = nothing changed or rolled back,
/// <see cref="Undetermined"/> = Detect threw, so the change was left exactly as journalled for the next pass.
/// </summary>
public sealed record RecoveryReport(IReadOnlyList<RecoveredChange> Changes, int InterruptedBatches, int Completed, int NeedsDecision, int Interrupted, int NotApplied, int Undetermined)
{
    public string Summary
    {
        get
        {
            if (InterruptedBatches == 0) return "Nothing to recover.";
            static string N(int n, string one, string many) => n == 1 ? $"1 {one}" : $"{n} {many}";
            var parts = new List<string> { $"{N(Completed, "change completed", "changes completed")}, {N(NeedsDecision, "needs", "need")} your decision" };
            if (Interrupted > 0) parts.Add($"{N(Interrupted, "change was not started", "changes were not started")} (interrupted: ask the user)");
            if (NotApplied > 0) parts.Add($"{N(NotApplied, "change was not applied", "changes were not applied")}");
            if (Undetermined > 0) parts.Add($"{N(Undetermined, "change could not be checked yet", "changes could not be checked yet")}");
            return string.Join("; ", parts) + ".";
        }
    }
}

/// <summary>
/// Crash recovery. Runs independently of any active catalog.
/// For every change still in flight (including interrupted Apply AND interrupted Undo) it re-runs Detect and decides from the REAL state:
/// target replaced or newly policy-controlled = Conflict; equals original = not applied (RolledBack when VerifyFailed; Reverted when Undoing);
/// equals target = run Verify(op, original) for Apply or restore to Verified for interrupted Undoing;
/// anything else = Conflict with the observed snapshot recorded.
/// A change that belongs to another account (<see cref="ChangeOwner"/>) is not read or settled.
/// It never resumes a Planned change, never calls Apply or Undo (it only reads the world and writes the journal), and it refuses to
/// act on a journal that fails authentication or requires an unsupported decoder version.
/// </summary>
public static class Recovery
{
    /// <summary>
    /// Classifies and runs catalog-independent crash recovery, explicitly differentiating
    /// <see cref="JournalRecoveryStatus.Busy"/>, <see cref="JournalRecoveryStatus.Corrupt"/>,
    /// <see cref="JournalRecoveryStatus.UnsupportedDecoder"/>, <see cref="JournalRecoveryStatus.NothingPending"/>,
    /// and <see cref="JournalRecoveryStatus.Recovered"/>.
    /// </summary>
    public static ClassifiedRecoveryResult RunClassified(ChangeJournal journal, ISystemAdapter adapter, IKillPoints? kill = null)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(adapter);
        kill ??= NoKillPoints.Instance;

        using var writer = journal.TryAcquireWriter();
        if (writer is null)
            return new ClassifiedRecoveryResult(JournalRecoveryStatus.Busy, null, "Another Revifox writer holds the journal lock.");

        var integrity = journal.Recheck();
        if (!integrity.Ok)
        {
            return integrity.Status == JournalIntegrityStatus.UnsupportedDecoder
                ? new ClassifiedRecoveryResult(JournalRecoveryStatus.UnsupportedDecoder, null, integrity.Reason)
                : new ClassifiedRecoveryResult(JournalRecoveryStatus.Corrupt, null, integrity.Reason);
        }

        var report = RunWithWriterHeld(journal, adapter, kill);
        return report.InterruptedBatches == 0 && report.Changes.Count == 0
            ? new ClassifiedRecoveryResult(JournalRecoveryStatus.NothingPending, report, report.Summary)
            : new ClassifiedRecoveryResult(JournalRecoveryStatus.Recovered, report, report.Summary);
    }

    /// <summary>
    /// Runs catalog-independent classified recovery when the caller ALREADY holds the journal writer lock
    /// (e.g., <c>UninstallRevertCoordinator</c> reconciling pending records before reverting).
    /// </summary>
    public static ClassifiedRecoveryResult RunClassifiedUnderHeldWriter(ChangeJournal journal, ISystemAdapter adapter, IKillPoints? kill = null)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(adapter);
        kill ??= NoKillPoints.Instance;

        var integrity = journal.Recheck();
        if (!integrity.Ok)
        {
            return integrity.Status == JournalIntegrityStatus.UnsupportedDecoder
                ? new ClassifiedRecoveryResult(JournalRecoveryStatus.UnsupportedDecoder, null, integrity.Reason)
                : new ClassifiedRecoveryResult(JournalRecoveryStatus.Corrupt, null, integrity.Reason);
        }

        var report = RunWithWriterHeld(journal, adapter, kill);
        return report.InterruptedBatches == 0 && report.Changes.Count == 0
            ? new ClassifiedRecoveryResult(JournalRecoveryStatus.NothingPending, report, report.Summary)
            : new ClassifiedRecoveryResult(JournalRecoveryStatus.Recovered, report, report.Summary);
    }

    public static RecoveryReport Run(ChangeJournal journal, ISystemAdapter adapter, IKillPoints? kill = null)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(adapter);
        kill ??= NoKillPoints.Instance;
        using var writer = journal.TryAcquireWriter();
        if (writer is null) return new RecoveryReport([], 0, 0, 0, 0, 0, 0);   // another session is running changes; a later pass looks again
        var integrity = journal.Recheck();
        if (!integrity.Ok)
        {
            journal.EnsureIntact();
            throw new JournalTamperedException(integrity.Reason);
        }

        return RunWithWriterHeld(journal, adapter, kill);
    }

    private static RecoveryReport RunWithWriterHeld(ChangeJournal journal, ISystemAdapter adapter, IKillPoints kill)
    {
        var rows = journal.Changes().Where(r => !ChangeOwner.IsAnotherAccounts(r, adapter)).ToList(); // another account's wait for that account
        foreach (var row in rows) adapter.Recall(row);
        var interruptedBatches = rows.Where(r => !ChangeStates.IsTerminal(r.State) && r.State != ChangeState.Conflict).Select(r => r.BatchId).ToHashSet(StringComparer.Ordinal);
        var recovered = new List<RecoveredChange>();
        var undetermined = 0;
        for (var i = 0; i < rows.Count; i++)
        {
            var row = rows[i];
            if (!ChangeStates.NeedsRecovery(row.State)) continue; // Planned: not resumed; terminal/Conflict: nothing to decide

            if (!TryDecode(row, out var op, out var original, out var target))
            {
                Write(journal, kill, i, row.ChangeId, ChangeState.Conflict, "The journal entry could not be read back.", null);
                recovered.Add(new(row.ChangeId, row.EntryId, row.State, ChangeState.Conflict, "unreadable entry"));
                continue;
            }

            StateSnapshot observed;
            try
            {
                kill.Reached(new(i, Step.RecoveryDetect, Phase.Before));
                observed = adapter.Detect(op);
                kill.Reached(new(i, Step.RecoveryDetect, Phase.After));
            }
            catch (Exception ex) when (ex is not SimulatedCrash)
            {
                undetermined++;
                recovered.Add(new(row.ChangeId, row.EntryId, row.State, row.State, "detect failed: " + ex.Message));
                continue;
            }

            ChangeState to;
            string note;
            if (Fingerprints.Changed(original.Fingerprint, observed.Fingerprint).Any(c => c.Name == Fingerprints.Image))
            {
                Write(journal, kill, i, row.ChangeId, ChangeState.Conflict, "The target was replaced (fingerprint changed) during the interruption.", observed);
                recovered.Add(new(row.ChangeId, row.EntryId, row.State, ChangeState.Conflict, "target replaced"));
                continue;
            }
            if (!Fingerprints.IsPolicyControlled(original.Fingerprint) && Fingerprints.IsPolicyControlled(observed.Fingerprint))
            {
                Write(journal, kill, i, row.ChangeId, ChangeState.Conflict, "The target became controlled by organizational policy during the interruption.", observed);
                recovered.Add(new(row.ChangeId, row.EntryId, row.State, ChangeState.Conflict, "target became policy-controlled"));
                continue;
            }

            // Reconcile interrupted Undo (ChangeState.Undoing) without writing to Windows.
            if (row.State == ChangeState.Undoing)
            {
                var gone = observed.Value == Vocabulary.Absent
                    && observed.Kind is OperationKind.SetServiceStartType or OperationKind.DisableScheduledTask or OperationKind.DisableStartupEntry;
                if (gone)
                {
                    to = ChangeState.NoLongerApplicable;
                    note = "The target no longer exists after the interrupted undo.";
                }
                else if (Vocabulary.MatchesStartupRestore(observed, original))
                {
                    to = ChangeState.Reverted;
                    note = "The undo had completed before the interruption; the original value is restored.";
                }
                else if (MatchesExpectedAppliedState(journal, row, observed, target))
                {
                    to = ChangeState.Verified;
                    note = "The undo was interrupted before changing the system; the applied value remains active and can be undone again.";
                }
                else
                {
                    Write(journal, kill, i, row.ChangeId, ChangeState.Conflict, "The system holds neither the original nor the applied value after an interrupted undo.", observed);
                    recovered.Add(new(row.ChangeId, row.EntryId, row.State, ChangeState.Conflict, "interrupted undo differs from both original and target"));
                    continue;
                }

                Write(journal, kill, i, row.ChangeId, to, note, null);
                recovered.Add(new(row.ChangeId, row.EntryId, row.State, to, note));
                continue;
            }

            if (Vocabulary.MatchesStartupRestore(observed, original))
            {
                to = row.State == ChangeState.VerifyFailed ? ChangeState.RolledBack : ChangeState.NotApplied;
                note = "The system still holds the original value; nothing was left changed.";
            }
            else if (Vocabulary.MatchesLogicalTarget(observed, target))
            {
                if (row.State == ChangeState.VerifyFailed)
                {
                    Write(journal, kill, i, row.ChangeId, ChangeState.Conflict, "Verification had failed and the system still holds the new value; undo or keep it.", observed);
                    recovered.Add(new(row.ChangeId, row.EntryId, row.State, ChangeState.Conflict, "verification had failed; the user decides"));
                    continue;
                }
                AdapterResult verify;
                try
                {
                    kill.Reached(new(i, Step.RecoveryVerify, Phase.Before));
                    verify = adapter.Verify(op, original);
                    kill.Reached(new(i, Step.RecoveryVerify, Phase.After));
                }
                catch (Exception ex) when (ex is not SimulatedCrash)
                {
                    Write(journal, kill, i, row.ChangeId, ChangeState.Conflict, "The new value is in place but could not be verified; undo or keep it.", observed);
                    recovered.Add(new(row.ChangeId, row.EntryId, row.State, ChangeState.Conflict, "verify failed to run: " + ex.Message));
                    continue;
                }
                if (verify.Outcome == AdapterOutcome.PreconditionFailed)
                {
                    Write(journal, kill, i, row.ChangeId, ChangeState.Conflict, "Verification refused due to target change: " + verify.Reason, verify.Observed ?? observed);
                    recovered.Add(new(row.ChangeId, row.EntryId, row.State, ChangeState.Conflict, "verification precondition failed"));
                    continue;
                }
                to = verify.IsOk ? ChangeState.Verified : ChangeState.VerifyFailed;
                note = verify.IsOk ? "The change had completed; verified after the interruption." : "Verification failed after the interruption: " + verify.Reason;
                Write(journal, kill, i, row.ChangeId, to, note, verify.IsOk ? (verify.Observed ?? observed) : null);
                recovered.Add(new(row.ChangeId, row.EntryId, row.State, to, note));
                continue;
            }
            else
            {
                Write(journal, kill, i, row.ChangeId, ChangeState.Conflict, "The system holds neither the original nor the intended value.", observed);
                recovered.Add(new(row.ChangeId, row.EntryId, row.State, ChangeState.Conflict, "differs from both original and target"));
                continue;
            }

            Write(journal, kill, i, row.ChangeId, to, note, null);
            recovered.Add(new(row.ChangeId, row.EntryId, row.State, to, note));
        }

        var finalRows = journal.Changes().Where(r => interruptedBatches.Contains(r.BatchId) && !ChangeOwner.IsAnotherAccounts(r, adapter)).ToList();
        return new RecoveryReport(
            recovered, interruptedBatches.Count,
            finalRows.Count(r => r.State == ChangeState.Verified),
            finalRows.Count(r => r.State is ChangeState.Conflict or ChangeState.VerifyFailed),
            finalRows.Count(r => r.State == ChangeState.Planned),
            finalRows.Count(r => r.State is ChangeState.NotApplied or ChangeState.RolledBack),
            undetermined);
    }

    private static bool MatchesExpectedAppliedState(ChangeJournal journal, JournalRow row, StateSnapshot observed, StateSnapshot target)
    {
        var recordedPostApply = journal.History(row.ChangeId)
            .LastOrDefault(h => h.State == ChangeState.Verified && h.ObservedText is not null)?.Observed;
        if (recordedPostApply is not null)
            return observed.SameState(recordedPostApply);
        return Vocabulary.MatchesLogicalTarget(observed, target);
    }

    private static bool TryDecode(JournalRow row, out Operation op, out StateSnapshot original, out StateSnapshot target)
    {
        op = null!;
        original = null!;
        target = null!;
        try
        {
            op = row.Operation;
            original = row.Original ?? throw new FormatException("no original");
            target = row.Target;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static void Write(ChangeJournal journal, IKillPoints kill, int i, string changeId, ChangeState to, string note, StateSnapshot? observed)
    {
        kill.Reached(new(i, Step.RecoveryWrite, Phase.Before));
        journal.BeforeCommit = () => kill.Reached(new(i, Step.RecoveryWrite, Phase.Mid));
        try { journal.Transition(changeId, to, note, observed); }
        finally { journal.BeforeCommit = null; }
        kill.Reached(new(i, Step.RecoveryWrite, Phase.After));
    }
}
