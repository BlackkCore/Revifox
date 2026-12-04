#if REVIFOX_SANDBOX_VALIDATION
using Revifox.Catalog;

namespace Revifox.Engine;

/// <summary>
/// Result of the single-entry Windows Sandbox validation run (apply -> verify -> undo -> verify).
/// <see cref="Passed"/> is true ONLY when apply made an actual change, verification succeeded,
/// journal-driven undo restored the exact original state, and journal integrity passed.
/// </summary>
public sealed record SandboxValidationOutcome(
    bool Passed,
    string FailureReason,
    string? ChangeId,
    StateSnapshot? OriginalBefore,
    StateSnapshot? AfterApply,
    AdapterResult? VerifyResult,
    UndoResult? UndoResult,
    StateSnapshot? AfterUndo,
    bool JournalIntegrityOk,
    IReadOnlyList<string> PreflightIssues);

/// <summary>
/// Separate, compile-time-gated Sandbox-only validation path for the single first M6 entry (<see cref="AllowedEntryId"/>).
/// Compiled ONLY when <c>-p:RevifoxSandboxValidation=true</c> (absent from all normal builds and never exposed over IPC).
/// Leaves <see cref="ExecutionGate.MinimumStatus"/> at <see cref="ValidationStatus.DevPcValidated"/> and leaves
/// <see cref="ExecutionOptions"/> unchanged. Reuses the exact engine lint, authorization, preflight, journal, runner,
/// adapter, and undo contracts.
/// </summary>
public static class SandboxSingleEntryValidation
{
    public const string AllowedEntryId = "disable-transparency-effects";
    public const string AllowedSettingKey = "visual-effects.transparency";
    private const long JournalBytesPerChange = 4096;

    public static SandboxValidationOutcome Run(
        string batchId,
        CatalogEntry rawEntry,
        string featureVersion,
        PcProfile pc,
        IReadOnlySet<string> approvedEntryIds,
        bool explicitOptIn,
        ChangeJournal journal,
        ISystemAdapter adapter,
        ITargetEnumerator targets,
        IPreflight preflight,
        IKillPoints? kill = null,
        IDependencyProbe? dependencies = null,
        long marginBytes = 50L * 1024 * 1024)
    {
        ArgumentNullException.ThrowIfNull(rawEntry);
        ArgumentNullException.ThrowIfNull(pc);
        ArgumentNullException.ThrowIfNull(approvedEntryIds);
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(adapter);
        ArgumentNullException.ThrowIfNull(targets);
        ArgumentNullException.ThrowIfNull(preflight);

        SandboxValidationOutcome Fail(
            string reason,
            string? changeId = null,
            StateSnapshot? originalBefore = null,
            StateSnapshot? afterApply = null,
            AdapterResult? verify = null,
            UndoResult? undo = null,
            StateSnapshot? afterUndo = null,
            bool journalOk = true,
            IReadOnlyList<string>? issues = null) =>
            new(false, reason, changeId, originalBefore, afterApply, verify, undo, afterUndo, journalOk, issues ?? []);

        if (!explicitOptIn)
            return Fail("explicit interactive opt-in is required to leave dry-run");
        if (string.IsNullOrWhiteSpace(featureVersion))
            return Fail("feature version is required");
        if (adapter is RealAdapterUnavailable)
            return Fail("the real adapter is not available");

        var entry = EngineAuthorization.SnapshotEntry(rawEntry);

        // Hard restriction to the single approved first M6 entry and its single allow-listed registry operation.
        if (!string.Equals(entry.Id, AllowedEntryId, StringComparison.Ordinal))
            return Fail($"Sandbox-only validation path is restricted to '{AllowedEntryId}'; refused '{entry.Id}'");
        if (entry.Apply is null || entry.Apply.Count != 1 || entry.Apply[0] is not SetRegistryValue regOp
            || !string.Equals(regOp.Setting.Value, AllowedSettingKey, StringComparison.Ordinal))
            return Fail($"Sandbox-only validation path is restricted to a single SetRegistryValue on '{AllowedSettingKey}'");

        // ENGINE-MUST 1 & 6: re-lint and re-validate through the closed operation set.
        var lint = CatalogLinter.Lint(new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = 1,
            Entries = [entry],
        });
        var lintErrors = lint.Where(f => f.Severity == LintSeverity.Error).Select(f => f.Code).Distinct().ToList();
        if (lintErrors.Count > 0)
            return Fail("failed lint at plan time: " + string.Join(", ", lintErrors));
        if (OperationInfo.Validate(regOp) is { } badOp)
            return Fail("target rejected at plan time: " + badOp);
        _ = Executor.Describe(OperationInfo.KindOf(regOp), regOp);

        // Require exact FakeTested status (never Draft, and never silently masking an already-promoted status). Read per edition on purpose: an entry
        // promoted only for another edition is FakeTested for this one, so a Sandbox run on this edition is exactly how it gains its own evidence.
        var status = ExecutionGate.StatusFor(entry, featureVersion, pc.Edition);
        if (status != ValidationStatus.FakeTested)
            return Fail($"validation status for {featureVersion} is {status}; Sandbox-only validation requires FakeTested");

        // Reuse the single authoritative EngineAuthorization contract (compatibility, managed PC, enumeration, policy, Microsoft/Safe, dependencies, approval).
        var forwardDecision = EngineAuthorization.AuthorizeForward(new ForwardAuthRequest(
            Entry: entry,
            SpecificOp: regOp,
            LiveTarget: null,
            FeatureVersion: featureVersion,
            Pc: pc,
            Targets: targets,
            Dependencies: dependencies,
            RequireLiveGate: false,
            ExplicitOptIn: true,
            ApprovedEntryIds: approvedEntryIds,
            PersistedMinimum: DependencyPolicy.Unestablished,
            EnforceMinimumValidationInDryRun: false,
            RequireApprovalEvenInDryRun: true));
        if (!forwardDecision.Authorized)
            return Fail(forwardDecision.Reason);

        var pre = preflight.Check(new PreflightRequest(JournalBytesPerChange, 0, 0, marginBytes));
        if (!pre.CanStart)
            return Fail("pre-flight failed: " + string.Join(" ", pre.Issues), issues: pre.Issues);

        StateSnapshot originalBefore;
        try { originalBefore = adapter.Detect(regOp); }
        catch (Exception ex) when (ex is not SimulatedCrash)
        {
            return Fail("could not detect original state: " + ex.Message, issues: pre.Issues);
        }

        var targetSnapshot = OperationInfo.TargetSnapshot(regOp);
        if (originalBefore.SameState(targetSnapshot))
        {
            return Fail(
                $"apply would produce no actual change: target '{regOp.Setting.Value}' is already {originalBefore.Value} (matches apply target {targetSnapshot.Value})",
                originalBefore: originalBefore,
                issues: pre.Issues);
        }

        // Reuse ChangeRunner with apply-time & rollback-time EngineAuthorization guards.
        string? ApplyGuard(ChangeSpec spec, StateSnapshot original)
        {
            var auth = EngineAuthorization.AuthorizeForward(new ForwardAuthRequest(
                Entry: entry,
                SpecificOp: spec.Operation,
                LiveTarget: original,
                FeatureVersion: featureVersion,
                Pc: pc,
                Targets: targets,
                Dependencies: dependencies,
                RequireLiveGate: false,
                ExplicitOptIn: true,
                ApprovedEntryIds: approvedEntryIds,
                PersistedMinimum: spec.DependencyPolicy,
                EnforceMinimumValidationInDryRun: false,
                RequireApprovalEvenInDryRun: true));
            return auth.Authorized ? null : auth.Reason;
        }

        string? RollbackGuard(JournalRow persistedRow, StateSnapshot current, StateSnapshot effectiveRestore) =>
            EngineAuthorization.AuthorizeAutomaticRollback(
                persistedRow,
                entry,
                persistedRow.Operation,
                current,
                effectiveRestore,
                pc,
                targets,
                dependencies);

        var spec = new ChangeSpec(entry.Id, 0, regOp, entry.Reversibility, entry.DependencyChecks);
        var batch = new ChangeRunner(journal, adapter, kill, ApplyGuard, RollbackGuard, dependencies).Run(batchId, [spec]);
        var row = batch.Changes.Single();

        if (batch.Halted)
            return Fail($"batch halted: {batch.HaltReason}", row.ChangeId, originalBefore, journalOk: journal.Recheck().Ok, issues: pre.Issues);
        if (row.State == ChangeState.NotApplied)
            return Fail($"apply produced no actual change (state=NotApplied: {row.Note})", row.ChangeId, originalBefore, journalOk: journal.Recheck().Ok, issues: pre.Issues);
        if (row.State != ChangeState.Verified)
            return Fail($"apply did not reach Verified (state={row.State}: {row.Note})", row.ChangeId, originalBefore, journalOk: journal.Recheck().Ok, issues: pre.Issues);

        // Independent post-apply read-back and adapter verification.
        StateSnapshot afterApply;
        try { afterApply = adapter.Detect(regOp); }
        catch (Exception ex) when (ex is not SimulatedCrash)
        {
            return Fail("post-apply detect failed: " + ex.Message, row.ChangeId, originalBefore, journalOk: journal.Recheck().Ok, issues: pre.Issues);
        }

        var verifyResult = adapter.Verify(regOp, originalBefore);
        if (!verifyResult.IsOk)
            return Fail($"post-apply verification failed ({verifyResult.Outcome}): {verifyResult.Reason}", row.ChangeId, originalBefore, afterApply, verifyResult, journalOk: journal.Recheck().Ok, issues: pre.Issues);
        if (!afterApply.SameState(targetSnapshot) || afterApply.SameState(originalBefore))
            return Fail($"apply did not change target from original ({originalBefore.Value}) to target ({targetSnapshot.Value}); observed {afterApply.Value}", row.ChangeId, originalBefore, afterApply, verifyResult, journalOk: journal.Recheck().Ok, issues: pre.Issues);

        // Reuse UndoService (journal-driven) and verify exact original state restoration.
        var undoService = new UndoService(journal, adapter, kill, targets, dependencies: dependencies);
        var undoResult = undoService.Undo(row.ChangeId, UndoOptions.Live);

        StateSnapshot? afterUndo = null;
        try { afterUndo = adapter.Detect(regOp); }
        catch (Exception ex) when (ex is not SimulatedCrash)
        {
            return Fail("post-undo detect failed: " + ex.Message, row.ChangeId, originalBefore, afterApply, verifyResult, undoResult, null, journal.Recheck().Ok, pre.Issues);
        }

        var integrity = journal.Recheck();
        if (undoResult.Verdict != UndoVerdict.Restore || !undoResult.WorldChanged || undoResult.State != ChangeState.Reverted)
            return Fail($"undo did not restore original ({undoResult.Verdict}/{undoResult.State}): {undoResult.Explanation}", row.ChangeId, originalBefore, afterApply, verifyResult, undoResult, afterUndo, integrity.Ok, pre.Issues);
        if (!afterUndo.SameState(originalBefore))
            return Fail($"undo failed to restore exact original state: expected {originalBefore.Value}, observed {afterUndo.Value}", row.ChangeId, originalBefore, afterApply, verifyResult, undoResult, afterUndo, integrity.Ok, pre.Issues);
        if (!integrity.Ok)
            return Fail("journal integrity check failed after undo: " + integrity.Reason, row.ChangeId, originalBefore, afterApply, verifyResult, undoResult, afterUndo, false, pre.Issues);

        return new SandboxValidationOutcome(
            Passed: true,
            FailureReason: "",
            ChangeId: row.ChangeId,
            OriginalBefore: originalBefore,
            AfterApply: afterApply,
            VerifyResult: verifyResult,
            UndoResult: undoResult,
            AfterUndo: afterUndo,
            JournalIntegrityOk: true,
            PreflightIssues: pre.Issues);
    }
}
#endif
