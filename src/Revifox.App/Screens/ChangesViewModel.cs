using System.Globalization;
using System.IO;
using System.Security.Principal;
using System.Windows.Input;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Presenters;
using Revifox.App.Quarantine;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Ipc.Contracts;
using Revifox.Quarantine;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed record ChangeRowModel(string ChangeId, string Entry, string State, string Note, bool Interrupted, bool CanUndo, ICommand UndoCommand, bool ShowUndo = true, bool NeedsDecision = false,
    ICommand? KeepCommand = null, bool CanKeep = false, ICommand? RetryCommand = null, bool CanRetry = false, ICommand? UndoRunCommand = null, bool CanUndoRun = false)
{
    public string UndoRunName => $"{Strings.Get("ButtonUndoRun")}: {Entry}";
    public override string ToString() => $"{Entry}. {State}";
    public string UndoName => $"{Strings.Get("ButtonUndo")}: {Entry}";
    public string KeepName => $"{Strings.Get("ConflictKeep")}: {Entry}";
    public string RetryName => $"{Strings.Get("ButtonRetry")}: {Entry}";
}

public sealed record ConflictModel(string ChangeId, string Title, string Body, string WeChanged, string Now, bool CanRestoreAnyway);

public sealed class QuarantineRowModel : Observable
{
    private bool _confirmPermanentDelete;

    public QuarantineRowModel(
        string id,
        string fileName,
        string detail,
        bool canAct,
        ICommand restoreCommand,
        Action<string, bool> deletePermanently)
    {
        Id = id;
        FileName = fileName;
        Detail = detail;
        CanAct = canAct;
        RestoreCommand = restoreCommand;
        DeletePermanentlyCommand = new RelayCommand(
            _ => deletePermanently(Id, ConfirmPermanentDelete),
            _ => CanAct && ConfirmPermanentDelete);
    }

    public string Id { get; }
    public string FileName { get; }
    public string Detail { get; }
    public bool CanAct { get; }
    public ICommand RestoreCommand { get; }
    public RelayCommand DeletePermanentlyCommand { get; }

    public bool ConfirmPermanentDelete
    {
        get => _confirmPermanentDelete;
        set
        {
            if (Set(ref _confirmPermanentDelete, value))
                DeletePermanentlyCommand.Changed();
        }
    }

    public string RestoreName => $"{Strings.Get("ButtonQuarantineRestore")}: {FileName}";
    public string ConfirmDeleteName => $"{Strings.Get("QuarantineConfirmIrreversible")}: {FileName}";
    public string DeleteName => $"{Strings.Get("ButtonQuarantineDeleteNow")}: {FileName}";
}

public sealed record RevertAllRowModel(string ChangeId, string Title, string Verdict, string Explanation)
{
    public string SummaryLine => $"{Title} ({Verdict}): {Explanation}";
    public override string ToString() => SummaryLine;
}

/// <summary>Revert Everything, or the undo of one run: a preview, an explicit tick, then the engine's own dependency-ordered revert.</summary>
public sealed class RevertAllViewModel : Observable
{
    private readonly Func<Task> _changed;
    private bool _revertBusy, _hasRevertPreview, _confirmRevertAll;
    private string _revertStatus = "", _revertSummary = "";
    private IReadOnlyList<RevertAllRowModel> _revertItems = [];

    private readonly bool _oneRun;
    private readonly Func<string, bool> _otherAccount;
    private string? _runId, _digest;

    public RevertAllViewModel(AppServices services, Func<Task> changed, bool oneRun = false, Func<string, bool>? otherAccount = null)
    {
        _oneRun = oneRun;
        _otherAccount = otherAccount ?? (_ => false);
        (Services, _changed) = (services, changed);
        PreviewRevertAllCommand = new RelayCommand(_ => _ = PreviewRevertAllAsync(), _ => CanRevertAll && !RevertBusy);
        ExecuteRevertAllCommand = new RelayCommand(_ => _ = ExecuteRevertAllAsync(), _ => CanRevertAll && !RevertBusy && HasRevertPreview && ConfirmRevertAll);
        CancelRevertAllCommand = new RelayCommand(_ => ClearRevertPreview(), _ => !RevertBusy && HasRevertPreview);
    }

    private AppServices Services { get; }

    public bool Shown => !_oneRun || _runId is not null;
    public string Heading => Strings.Get(_oneRun ? "UndoRunHeading" : "SettingsRevert");
    public string Help => Strings.Get(_oneRun ? "UndoRunHelp" : "SettingsRevertHelp");
    public string PreviewText => Strings.Get(_oneRun ? "ButtonUndoRun" : "ButtonRevertAll");
    public string ConfirmText => Strings.Get(_oneRun ? "UndoRunConfirmCheck" : "RevertAllConfirmCheck");
    public string ExecuteText => Strings.Get(_oneRun ? "ButtonUndoRunConfirm" : "ButtonRevertAllConfirm");
    private string IdPrefix => _oneRun ? "undo-run" : "revert-all";
    public string PreviewId => IdPrefix + "-preview";
    public string CancelId => IdPrefix + "-cancel";
    public string CheckId => IdPrefix + "-confirm-check";
    public string ExecuteId => IdPrefix + "-execute";

    public bool CanRevertAll => !Services.DiagnosisOnly && !Services.Engine.IsDiagnosisOnly && Services.Engine is not PortableDiagnosisOnlyEngineClient and not PrivateDiagnosisOnlyEngineClient;
    public string UnavailableNote => CanRevertAll ? "" : Strings.Get(Services.DiagnosisOnly ? "ApplyOptInDiagnosisOnly" : "ApplyOptInPortable");
    public RelayCommand PreviewRevertAllCommand { get; }
    public RelayCommand ExecuteRevertAllCommand { get; }
    public RelayCommand CancelRevertAllCommand { get; }
    public bool RevertBusy { get => _revertBusy; private set { if (Set(ref _revertBusy, value)) { PreviewRevertAllCommand.Changed(); ExecuteRevertAllCommand.Changed(); CancelRevertAllCommand.Changed(); } } }
    public bool HasRevertPreview { get => _hasRevertPreview; private set { if (Set(ref _hasRevertPreview, value)) { ExecuteRevertAllCommand.Changed(); CancelRevertAllCommand.Changed(); } } }
    public bool ConfirmRevertAll { get => _confirmRevertAll; set { if (Set(ref _confirmRevertAll, value)) ExecuteRevertAllCommand.Changed(); } }
    public string RevertStatus { get => _revertStatus; private set { if (Set(ref _revertStatus, value)) Raise(nameof(HasRevertStatus)); } }
    public bool HasRevertStatus => RevertStatus.Length > 0;
    public string RevertSummary { get => _revertSummary; private set { if (Set(ref _revertSummary, value)) Raise(nameof(HasRevertSummary)); } }
    public bool HasRevertSummary => RevertSummary.Length > 0;
    public IReadOnlyList<RevertAllRowModel> RevertItems { get => _revertItems; private set { if (Set(ref _revertItems, value)) Raise(nameof(HasRevertItems)); } }
    public bool HasRevertItems => RevertItems.Count > 0;

    public void ClearRevertPreview()
    {
        HasRevertPreview = false;
        ConfirmRevertAll = false;
        RevertSummary = "";
        RevertItems = [];
    }

    public Task PreviewRunAsync(string runId)
    {
        if (RevertBusy) return Task.CompletedTask;
        _runId = runId;
        Raise(nameof(Shown));
        return PreviewRevertAllAsync();
    }

    private IReadOnlyList<RevertAllRowModel> Rows(RevertAllOutcome r)
    {
        var options = Services.Data.LoadReview().Options.ToDictionary(o => o.EntryId);
        // One run's preview says which group each row is in, and lists the groups in that order.
        (int Order, string Key) Group(RevertAllEntryOutcome i) => i.Verdict switch
        {
            WireUndoVerdict.Restore when !r.DryRun => (0, "Verdict_Restore"),
            WireUndoVerdict.Restore when options.GetValueOrDefault(i.EntryId)?.Reversibility == ReversibilityClass.PartlyReversible => (1, "RunGroup_Partly"),
            WireUndoVerdict.Restore => (0, "RunGroup_Restore"),
            WireUndoVerdict.AlreadyReverted or WireUndoVerdict.NoLongerApplicable => (2, "RunGroup_Clean"),
            WireUndoVerdict.Conflict => (3, "RunGroup_Outside"),
            WireUndoVerdict.Withheld => (4, "RunGroup_Held"),
            WireUndoVerdict.NotUndoable when _otherAccount(i.ChangeId) => (6, "RunGroup_OtherAccount"),
            WireUndoVerdict.NotUndoable when i.State is WireChangeState.Planned or WireChangeState.NotApplied => (7, "RunGroup_NeverMade"),
            _ => (5, "Verdict_" + i.Verdict),
        };
        var shown = _oneRun ? r.Items.OrderBy(i => Group(i).Order).ToList() : r.Items;
        return [.. shown.Select(i => new RevertAllRowModel(i.ChangeId, options.GetValueOrDefault(i.EntryId)?.Title ?? i.EntryId,
            Strings.Get(_oneRun ? Group(i).Key : "Verdict_" + i.Verdict), Fmt.EngineDetail(i.Explanation)))];
    }

    public async Task PreviewRevertAllAsync()
    {
        if (!CanRevertAll || RevertBusy) return;
        RevertBusy = true;
        RevertStatus = "";
        ClearRevertPreview();
        try
        {
            var request = "revert-preview-" + Guid.NewGuid().ToString("N");
            var r = _runId is { } run
                ? await Services.Engine.PlanUndoRunAsync(run, request, CancellationToken.None)
                : await Services.Engine.PlanRevertAllAsync(request, CancellationToken.None);
            _digest = r.PlanDigest;
            RevertItems = Rows(r);
            if (r.Items.Count == 0)
            {
                RevertStatus = Strings.Get("RevertAllNothingToRevert");
                HasRevertPreview = false;
            }
            else
            {
                RevertSummary = Fmt.S("RevertAllPreviewFormat", r.RestoredCount, r.AlreadyCleanCount, r.SkippedOrUnchangedCount, r.FailedCount) + Remaining(r);
                HasRevertPreview = true;
            }
        }
        catch (EngineNotDryRunException)
        {
            RevertStatus = Strings.Get("PlanNotDryRun");
        }
        catch (EngineUnavailableException ex)
        {
            RevertStatus = Strings.Get(ex.TextKey);
        }
        finally
        {
            RevertBusy = false;
            await _changed();
        }
    }

    public async Task ExecuteRevertAllAsync()
    {
        if (!CanRevertAll || RevertBusy || !HasRevertPreview || !ConfirmRevertAll) return;
        RevertBusy = true;
        try
        {
            var request = "revert-all-" + Guid.NewGuid().ToString("N");
            var r = _runId is { } run
                ? await Services.Engine.UndoRunAsync(run, request, _digest!, CancellationToken.None)
                : await Services.Engine.RevertAllAsync(request, CancellationToken.None);
            RevertItems = Rows(r);
            RevertSummary = Fmt.S("RevertAllResultSummaryFormat", r.RestoredCount, r.AlreadyCleanCount, r.SkippedOrUnchangedCount, r.FailedCount) + Remaining(r);
            RevertStatus = Strings.Get(r.AllClean ? "RevertAllDoneClean" : "RevertAllDonePartial");
            HasRevertPreview = false;
            ConfirmRevertAll = false;
        }
        catch (EngineNotLiveException)
        {
            RevertStatus = Strings.Get("RevertAllNotLive");
        }
        catch (EngineUnavailableException ex)
        {
            // A denied or changed plan is refused before any write. Anything else may have happened part way.
            ClearRevertPreview();
            RevertStatus = Strings.Get(ex.Code switch { ErrorCode.ConsentDenied => "RevertAllDeclined", ErrorCode.ConsentUnavailable => "RevertAllConsentUnavailable", ErrorCode.ConsentExpired => "RevertAllExpired", ErrorCode.PreviewChanged => "RevertAllPlanChanged", _ => "RevertAllUnknown" });
        }
        finally
        {
            RevertBusy = false;
            await _changed();
        }
    }

    // The engine handles a bounded number per pass; the rest are counted but not listed.
    private string Remaining(RevertAllOutcome r) =>
        r.RemainingCount > 0 ? " " + Fmt.S(_oneRun ? "UndoRunRemainingFormat" : "RevertAllRemainingFormat", r.RemainingCount) : "";
}

public sealed class ChangesViewModel : ScreenViewModel
{
    private IReadOnlyList<ChangeRowModel> _rows = [];
    private IReadOnlyList<QuarantineRowModel> _quarantineItems = [];
    private BannerView? _banner;
    private BannerView? _quarantineBanner;
    private ConflictModel? _conflict;
    private string _quarantineSummary = "";
    private bool _unavailable, _loaded, _quarantineTampered, _hasExpiredQuarantine, _hasUnresolvedRecovery;
    private int _needsDecisionCount;

    public ChangesViewModel(AppServices s, Func<string?>? chooseFile = null, Func<string, bool>? confirmMove = null) : base(s)
    {
        ShowOlderCommand = new RelayCommand(_ => ShowOlder());
        KeepCurrentCommand = new RelayCommand(_ => _ = KeepCurrentAsync());
        RestoreAnywayCommand = new RelayCommand(_ => _ = UndoAsync(Conflict!.ChangeId, restoreAnyway: true), _ => Conflict is { CanRestoreAnyway: true } && Demo is not null);
        RetryCommand = new RelayCommand(_ => _ = LoadAsync(startEngine: true));
        Revert = new RevertAllViewModel(s, () => LoadAsync(preserveBanner: true));
        RunUndo = new RevertAllViewModel(s, () => LoadAsync(preserveBanner: true), oneRun: true, otherAccount: id => _otherAccounts.Contains(id));
        chooseFile ??= s.Quarantine.IsSimulated ? () => FixtureUserQuarantineService.SampleSourcePath : QuarantineFileDialog.Choose;
        confirmMove ??= QuarantineFileDialog.Confirm;
        ChooseQuarantineFileCommand = new RelayCommand(_ => ChooseQuarantineFile(chooseFile, confirmMove), _ => !QuarantineTampered && !Services.Quarantine.IsDiagnosisOnlyBlocked);
        PurgeExpiredCommand = new RelayCommand(_ => PurgeExpiredQuarantine(), _ => HasExpiredQuarantine && !QuarantineTampered && !Services.Quarantine.IsDiagnosisOnlyBlocked);
    }

    public override string Key => "changes";
    public override string Title => Strings.Get("NavChanges");
    public override SymbolRegular Symbol => SymbolRegular.ArrowUndo24;

    public event Action<string>? FocusRequested;

    public RevertAllViewModel Revert { get; }
    public RevertAllViewModel RunUndo { get; }
    private HashSet<string> _otherAccounts = [];

    private async Task PreviewRunAsync(string runId)
    {
        await RunUndo.PreviewRunAsync(runId);
        FocusRequested?.Invoke(RunUndo.PreviewId);
    }
    public RelayCommand KeepCurrentCommand { get; }
    public RelayCommand RestoreAnywayCommand { get; }
    public RelayCommand RetryCommand { get; }
    public RelayCommand PurgeExpiredCommand { get; }
    public RelayCommand ChooseQuarantineFileCommand { get; }
    public string ChooseFileLabel => Strings.Get(Services.Quarantine.IsSimulated ? "QuarantineSampleFile" : "ChooseQuarantineFile");
    public IReadOnlyList<ChangeRowModel> Rows { get => _rows; private set { if (Set(ref _rows, value)) Raise(nameof(HasRows)); } }

    // Laying out hundreds of rows at once stalls the page: show the latest, plus every older one that still needs the user.
    private const int RowsPerPage = 50;
    private IReadOnlyList<(ChangeRowModel Row, bool Needs)> _all = [];
    private int _page = RowsPerPage;
    public bool HasOlder => _all.Take(_all.Count - _page).Any(x => !x.Needs);

    private void ShowRows(IReadOnlyList<(ChangeRowModel Row, bool Needs)> all)
    {
        _all = all;
        Rows = [.. all.Where((x, i) => x.Needs || i >= all.Count - _page).Select(x => x.Row)];
        Raise(nameof(HasOlder));
    }

    public void ShowOlder()
    {
        _page += RowsPerPage;
        ShowRows(_all);
    }
    public bool HasRows => Rows.Count > 0;
    public bool HasUnresolvedRecovery { get => _hasUnresolvedRecovery; private set => Set(ref _hasUnresolvedRecovery, value); }
    public int NeedsDecisionCount { get => _needsDecisionCount; private set => Set(ref _needsDecisionCount, value); }
    public RelayCommand ShowOlderCommand { get; }
    public string ListNote { get => _listNote; private set => Set(ref _listNote, value); }
    private string _listNote = "";
    public IReadOnlyList<QuarantineRowModel> QuarantineItems { get => _quarantineItems; private set { if (Set(ref _quarantineItems, value)) Raise(nameof(HasQuarantineItems)); } }
    public bool HasQuarantineItems => QuarantineItems.Count > 0;
    public string QuarantineSummary { get => _quarantineSummary; private set => Set(ref _quarantineSummary, value); }
    public bool QuarantineTampered
    {
        get => _quarantineTampered;
        private set
        {
            if (!Set(ref _quarantineTampered, value)) return;
            ChooseQuarantineFileCommand.Changed();
            PurgeExpiredCommand.Changed();
        }
    }
    public bool HasExpiredQuarantine { get => _hasExpiredQuarantine; private set { if (Set(ref _hasExpiredQuarantine, value)) PurgeExpiredCommand.Changed(); } }
    public BannerView? Banner { get => _banner; private set => Set(ref _banner, value); }
    public BannerView? QuarantineBanner { get => _quarantineBanner; private set => Set(ref _quarantineBanner, value); }
    public ConflictModel? Conflict { get => _conflict; private set { if (Set(ref _conflict, value)) { Raise(nameof(HasConflict)); RestoreAnywayCommand.Changed(); } } }
    public bool HasConflict => Conflict is not null;
    public bool PortableDiagnosisOnly => Services.Engine.IsDiagnosisOnly && !Services.DiagnosisOnly;
    public bool ReadOnly => Demo is null && !Live && !PortableDiagnosisOnly && !Services.DiagnosisOnly;
    private IUndoDemo? Demo => Services.Engine as IUndoDemo;
    public bool Live { get => _live; private set { if (Set(ref _live, value)) { Raise(nameof(ReadOnly)); Raise(nameof(EngineLabel)); } } }
    private bool _live;
    public bool Unavailable { get => _unavailable; private set { if (Set(ref _unavailable, value)) Raise(nameof(ShowEngineUnavailable)); } }
    public bool ShowEngineUnavailable => Unavailable && !PortableDiagnosisOnly;
    public bool Loaded { get => _loaded; private set => Set(ref _loaded, value); }
    public string EngineLabel => Strings.Get(Services.DiagnosisOnly ? "Engine_DiagnosisOnly" : PortableDiagnosisOnly ? "Engine_PortableDiagnosisOnly" : Live ? "Engine_ConnectedLive" : "Engine_" + Services.Engine.Connection);

    public override void Refresh() => _ = LoadAsync();

    public async Task LoadAsync(bool startEngine = false, bool preserveBanner = false)
    {
        LoadQuarantine();
        ListNote = "";
        if (Services.DiagnosisOnly)
        {
            Live = false;
            Unavailable = false;
            ShowRows([]);
            HasUnresolvedRecovery = false;
            NeedsDecisionCount = 0;
            Banner = BannerView.Note(Strings.Get("ChangesDiagnosisOnlyBanner"));
            Loaded = true;
            Raise(nameof(EngineLabel));
            return;
        }
        if (PortableDiagnosisOnly)
        {
            Live = false;
            Unavailable = true;
            ShowRows([]);
            HasUnresolvedRecovery = false;
            NeedsDecisionCount = 0;
            Banner = null;
            Loaded = true;
            Raise(nameof(EngineLabel));
            return;
        }
        try
        {
            var status = await (startEngine ? Services.Engine.StartAndGetStatusAsync(CancellationToken.None) : Services.Engine.GetStatusAsync(CancellationToken.None));
            Live = !status.DryRun && Demo is null && Services.Engine.Connection == EngineConnection.Connected;
            Unavailable = false;
            HasUnresolvedRecovery = status.HasUnresolvedRecovery;
            NeedsDecisionCount = status.NeedsDecisionCount;
            var options = Services.Data.LoadReview().Options.ToDictionary(o => o.EntryId);
            _otherAccounts = [.. status.Changes.Where(c => c.OtherAccount).Select(c => c.ChangeId)];
            // "Undo this run" sits on each run's newest row that can still be undone.
            var offersRun = status.Changes.Where(c => c.RunId is not null && !c.OtherAccount && c.State is WireChangeState.Verified or WireChangeState.Conflict)
                .GroupBy(c => c.RunId).Select(g => g.Last().ChangeId).ToHashSet(StringComparer.Ordinal);
            ShowRows([.. status.Changes.Select(c => (Row(c, options, offersRun.Contains(c.ChangeId)), !c.OtherAccount && (c.State == WireChangeState.Conflict || IsUnresolved(c.State))))]);
            ListNote = status.Truncated ? Fmt.S("ChangesListShortenedFormat", status.Changes.Count, status.TotalCount) : "";

            // Surface startup crash-recovery report and unresolved decisions clearly.
            if (!preserveBanner)
            {
                var unchecked_ = status.Changes.Count(c => IsUnresolved(c.State) && !c.OtherAccount);
                if (Live && unchecked_ > 0) // a real engine re-checked them just now and could not
                    Banner = BannerView.Heads(Fmt.S("RecoveryUncheckedFormat", unchecked_));
                else if (status.Recovery is { InterruptedBatches: > 0 } rec)
                    Banner = BannerView.Heads(Fmt.S("RecoverySummaryFormat", Fmt.S("RecoveryCountsFormat", rec.Completed, rec.NeedsDecision, rec.Interrupted, rec.NotApplied, rec.Undetermined)));
                else if (status.Changes.Any(c => IsInterrupted(c.State) && !c.OtherAccount))
                    Banner = BannerView.Heads(Strings.Get("InterruptedBatch"));
                else if (status.NeedsDecisionCount > 0)
                    Banner = BannerView.Heads(Fmt.S("RecoveryNeedsDecisionFormat", status.NeedsDecisionCount));
                else if (Banner?.Message == Strings.Get("EngineUnavailable"))
                    Banner = null;
            }
        }
        catch (EngineUnavailableException ex)
        {
            Live = false;
            Unavailable = true;
            HasUnresolvedRecovery = false;
            NeedsDecisionCount = 0;
            ShowRows([]);
            Banner = ex.OtherVersion ? BannerView.Heads(Strings.Get(ex.TextKey)) : null;
        }
        Loaded = true;
        Raise(nameof(EngineLabel));
        if (Services.PendingRunUndo is { } pending)
        {
            Services.PendingRunUndo = null;
            await PreviewRunAsync(pending);
        }
    }

    public Task KeepCurrentAsync() => Conflict?.ChangeId is { } id ? KeepCurrentAsync(id) : Task.CompletedTask;

    public async Task KeepCurrentAsync(string id)
    {
        if (Demo is null && Live)
        {
            try
            {
                _ = await Services.Engine.KeepCurrentAsync(id, CancellationToken.None);
            }
            catch (EngineNotLiveException)
            {
                Banner = BannerView.Problem(Strings.Get("UndoNotLive"));
                await LoadAsync();
                return;
            }
            catch (EngineUnavailableException ex)
            {
                Banner = BannerView.Heads(Strings.Get(ex.TextKey));
                return;
            }
        }
        Conflict = null;
        Banner = BannerView.Note(Strings.Get("ConflictKept"));
        if (Demo is null) await LoadAsync(preserveBanner: true);
        FocusRequested?.Invoke(id);
    }

    public void LoadQuarantine()
    {
        if (Services.Quarantine.IsDiagnosisOnlyBlocked)
        {
            QuarantineTampered = false;
            HasExpiredQuarantine = false;
            QuarantineItems = [];
            QuarantineSummary = "";
            QuarantineBanner = BannerView.Note(Services.Quarantine.DiagnosisOnlyRefusalMessage);
            ChooseQuarantineFileCommand.Changed();
            PurgeExpiredCommand.Changed();
            return;
        }

        var snap = Services.Quarantine.LoadSnapshot();
        QuarantineTampered = snap.ManifestTampered;
        HasExpiredQuarantine = snap.ExpiredItemCount > 0;
        if (snap.ManifestTampered)
        {
            QuarantineItems = [];
            QuarantineSummary = "";
            QuarantineBanner = BannerView.Problem(Strings.Get("QuarantineTamperedBanner"));
            return;
        }

        QuarantineSummary = Fmt.S(
            "QuarantineAccountingFormat",
            FormatBytes(snap.FreedNowBytes),
            FormatBytes(snap.AfterQuarantineBytes),
            snap.ActiveItemCount);
        QuarantineItems = [.. snap.Items.Select(item =>
            new QuarantineRowModel(
                item.Id,
                item.FileName,
                Fmt.S("QuarantineExpiryFormat", FormatBytes(item.SizeBytes), item.ExpiresAtUtc.ToLocalTime().ToString("d", CultureInfo.CurrentCulture)),
                canAct: item.State == QuarantineState.Quarantined,
                restoreCommand: new RelayCommand(_ => RestoreQuarantineItem(item.Id), _ => item.State == QuarantineState.Quarantined),
                deletePermanently: DeleteQuarantineItemPermanently))];
    }

    private void ChooseQuarantineFile(Func<string?> chooseFile, Func<string, bool> confirmMove)
    {
        if (Services.Quarantine.IsDiagnosisOnlyBlocked)
        {
            QuarantineBanner = BannerView.Heads(Services.Quarantine.DiagnosisOnlyRefusalMessage);
            return;
        }

        if (!Services.Quarantine.IsSimulated)
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                QuarantineBanner = BannerView.Heads(Strings.Get("QuarantineRequiresStandardUser"));
                return;
            }
        }

        var sourcePath = chooseFile();
        if (string.IsNullOrEmpty(sourcePath) || !confirmMove(sourcePath)) return;

        QuarantineResult result;
        try { result = Services.Quarantine.QuarantineFile(sourcePath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            QuarantineBanner = BannerView.Problem(Fmt.S("QuarantineActionRefusedFormat", ex.Message));
            return;
        }
        if (result.Outcome == QuarantineOutcome.Quarantined && result.Entry is not null)
            QuarantineBanner = BannerView.Good(Fmt.S("QuarantineMovedBanner", Path.GetFileName(result.Entry.OriginalPath)));
        else if (result.Outcome == QuarantineOutcome.RefusedManifestTampered)
            QuarantineBanner = BannerView.Problem(Strings.Get("QuarantineTamperedBanner"));
        else
            QuarantineBanner = BannerView.Heads(Fmt.S("QuarantineActionRefusedFormat", result.Reason));
        LoadQuarantine();
    }

    public void RestoreQuarantineItem(string entryId)
    {
        var result = Services.Quarantine.RestoreItem(entryId, overwriteExisting: false);
        if (result.Outcome == RestoreOutcome.Restored && result.Entry is not null)
            QuarantineBanner = BannerView.Good(Fmt.S("QuarantineRestoredBanner", Path.GetFileName(result.Entry.OriginalPath)));
        else if (result.Outcome == RestoreOutcome.RefusedManifestTampered)
            QuarantineBanner = BannerView.Problem(Strings.Get("QuarantineTamperedBanner"));
        else
            QuarantineBanner = BannerView.Heads(Fmt.S("QuarantineActionRefusedFormat", result.Reason));
        LoadQuarantine();
    }

    public void DeleteQuarantineItemPermanently(string entryId, bool confirmedIrreversible)
    {
        var report = Services.Quarantine.DeletePermanently(entryId, confirmedIrreversible);
        if (report.ManifestTampered)
            QuarantineBanner = BannerView.Problem(Strings.Get("QuarantineTamperedBanner"));
        else if (report.PurgedCount > 0)
            QuarantineBanner = BannerView.Good(Fmt.S("QuarantineDeletedBanner", FormatBytes(report.BytesFreed)));
        else
            QuarantineBanner = BannerView.Heads(Fmt.S("QuarantineActionRefusedFormat", report.Notes.FirstOrDefault() ?? ""));
        LoadQuarantine();
    }

    public void PurgeExpiredQuarantine()
    {
        var report = Services.Quarantine.PurgeExpired();
        if (report.ManifestTampered)
            QuarantineBanner = BannerView.Problem(Strings.Get("QuarantineTamperedBanner"));
        else if (report.PurgedCount > 0)
            QuarantineBanner = BannerView.Good(Fmt.S("QuarantinePurgedBanner", report.PurgedCount, FormatBytes(report.BytesFreed)));
        else
            QuarantineBanner = BannerView.Note(Fmt.S("QuarantinePurgedBanner", 0, FormatBytes(0)));
        LoadQuarantine();
    }

    private static string FormatBytes(long bytes)
    {
        // The unit is in the UI language: a Latin unit beside Persian digits splits the quantity in right-to-left text.
        if (bytes < 1024) return Fmt.S("BytesFormat_B", bytes);
        if (bytes < 1024L * 1024) return Fmt.S("BytesFormat_KB", (bytes / 1024.0).ToString("0.#", CultureInfo.CurrentCulture));
        if (bytes < 1024L * 1024 * 1024) return Fmt.S("BytesFormat_MB", (bytes / (1024.0 * 1024)).ToString("0.#", CultureInfo.CurrentCulture));
        return Fmt.S("BytesFormat_GB", (bytes / (1024.0 * 1024 * 1024)).ToString("0.##", CultureInfo.CurrentCulture));
    }

    private static bool IsInterrupted(WireChangeState s) => s == WireChangeState.Planned || IsUnresolved(s);

    /// <summary>The engine could not resolve this change (it could not read the system): it can be checked again or kept as it is.</summary>
    private static bool IsUnresolved(WireChangeState s) => s is WireChangeState.OriginalRecorded or WireChangeState.Applying or WireChangeState.Applied or WireChangeState.VerifyFailed or WireChangeState.Undoing;

    private static bool IsNeedsDecision(WireChangeState s) => s is WireChangeState.Conflict or WireChangeState.VerifyFailed;

    private ChangeRowModel Row(ChangeRecord c, IReadOnlyDictionary<string, FixOption> options, bool offersRun)
    {
        var offered = (Demo is not null || Live) && !c.OtherAccount;
        // match the engine's exact Undo rule — only Verified or Conflict rows can be undone.
        var canUndo = offered && c.State is WireChangeState.Verified or WireChangeState.Conflict;
        // N1: every state that blocks a new apply has a way out. Retry reads the status again, which makes the engine re-check.
        var canKeep = offered && Demo is null && (c.State == WireChangeState.Conflict || IsUnresolved(c.State));
        var canRetry = offered && Demo is null && IsUnresolved(c.State);
        var option = options.GetValueOrDefault(c.EntryId);
        var note = c.OtherAccount ? Strings.Get("ChangeOtherAccountNote") : Fmt.EngineDetail(c.Note);
        // The engine stays the judge of what Undo can do; this only repeats what the change list says about the entry.
        if (option is { Reversibility: not ReversibilityClass.Reversible }) note = (note + " " + Present.Reversibility(option.Reversibility).Text + ".").Trim();
        return new ChangeRowModel(
            c.ChangeId,
            option?.Title ?? c.EntryId,
            Strings.Get("ChangeState_" + c.State),
            note,
            IsInterrupted(c.State),
            canUndo,
            new RelayCommand(_ => _ = UndoAsync(c.ChangeId, false), _ => canUndo),
            ShowUndo: offered,
            NeedsDecision: IsNeedsDecision(c.State) && !c.OtherAccount,
            KeepCommand: new RelayCommand(_ => _ = KeepCurrentAsync(c.ChangeId), _ => canKeep),
            CanKeep: canKeep,
            RetryCommand: new RelayCommand(_ => _ = LoadAsync(startEngine: true), _ => canRetry),
            CanRetry: canRetry,
            UndoRunCommand: new RelayCommand(_ => _ = PreviewRunAsync(c.RunId!), _ => offered && offersRun),
            CanUndoRun: offered && offersRun);
    }

    public async Task UndoAsync(string changeId, bool restoreAnyway)
    {
        if (Demo is null && (!Live || restoreAnyway)) return;
        try
        {
            var r = Demo is { } demo ? await demo.UndoAsync(changeId, restoreAnyway, CancellationToken.None) : await Services.Engine.UndoChangeAsync(changeId, CancellationToken.None);
            Conflict = null;
            if (r.Verdict == WireUndoVerdict.Conflict)
            {
                Conflict = new ConflictModel(changeId, Strings.Get("ConflictTitle"), Strings.Get("ConflictBodyLive"), Fmt.EngineDetail(r.Explanation), Strings.Get("Verdict_Conflict"), IsAdvanced && Demo is not null);
                Banner = null;
            }
            else
            {
                var text = Fmt.S("UndoResultFormat", Strings.Get("Verdict_" + r.Verdict), Fmt.EngineDetail(r.Explanation)) + (r.Recommendation is { Length: > 0 } rec ? " " + Fmt.EngineDetail(rec) : "");
                Banner = r.Verdict is WireUndoVerdict.Restore or WireUndoVerdict.AlreadyReverted ? BannerView.Good(text) : BannerView.Heads(text);
            }
            await LoadAsync(preserveBanner: true);
            FocusRequested?.Invoke(Conflict is not null ? "conflict" : changeId);
        }
        catch (EngineNotLiveException)
        {
            Banner = BannerView.Problem(Strings.Get("UndoNotLive"));
            await LoadAsync();
        }
        catch (EngineUnavailableException ex)
        {
            Banner = BannerView.Heads(Strings.Get(ex.TextKey));
        }
    }
}
