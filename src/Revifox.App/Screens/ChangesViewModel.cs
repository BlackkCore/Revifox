using System.Globalization;
using System.IO;
using System.Security.Principal;
using System.Windows.Input;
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
    ICommand? KeepCommand = null, bool CanKeep = false, ICommand? RetryCommand = null, bool CanRetry = false)
{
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
        KeepCurrentCommand = new RelayCommand(_ => _ = KeepCurrentAsync());
        RestoreAnywayCommand = new RelayCommand(_ => _ = UndoAsync(Conflict!.ChangeId, restoreAnyway: true), _ => Conflict is { CanRestoreAnyway: true } && Demo is not null);
        RetryCommand = new RelayCommand(_ => _ = LoadAsync(startEngine: true));
        chooseFile ??= s.Quarantine.IsSimulated ? () => FixtureUserQuarantineService.SampleSourcePath : QuarantineFileDialog.Choose;
        confirmMove ??= QuarantineFileDialog.Confirm;
        ChooseQuarantineFileCommand = new RelayCommand(_ => ChooseQuarantineFile(chooseFile, confirmMove), _ => !QuarantineTampered && !Services.Quarantine.IsDiagnosisOnlyBlocked);
        PurgeExpiredCommand = new RelayCommand(_ => PurgeExpiredQuarantine(), _ => HasExpiredQuarantine && !QuarantineTampered && !Services.Quarantine.IsDiagnosisOnlyBlocked);
    }

    public override string Key => "changes";
    public override string GroupKey => "NavGroupFix";
    public override string Title => Strings.Get("NavChanges");
    public override SymbolRegular Symbol => SymbolRegular.ArrowUndo24;

    public event Action<string>? FocusRequested;

    public RelayCommand KeepCurrentCommand { get; }
    public RelayCommand RestoreAnywayCommand { get; }
    public RelayCommand RetryCommand { get; }
    public RelayCommand PurgeExpiredCommand { get; }
    public RelayCommand ChooseQuarantineFileCommand { get; }
    public string ChooseFileLabel => Strings.Get(Services.Quarantine.IsSimulated ? "QuarantineSampleFile" : "ChooseQuarantineFile");
    public IReadOnlyList<ChangeRowModel> Rows { get => _rows; private set { if (Set(ref _rows, value)) Raise(nameof(HasRows)); } }
    public bool HasRows => Rows.Count > 0;
    public bool HasUnresolvedRecovery { get => _hasUnresolvedRecovery; private set => Set(ref _hasUnresolvedRecovery, value); }
    public int NeedsDecisionCount { get => _needsDecisionCount; private set => Set(ref _needsDecisionCount, value); }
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
        if (Services.DiagnosisOnly)
        {
            Live = false;
            Unavailable = false;
            Rows = [];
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
            Rows = [];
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
            var titles = Services.Data.LoadReview().Options.ToDictionary(o => o.EntryId, o => o.Title);
            Rows = [.. status.Changes.Select(c => Row(c, titles))];

            // H1: surface startup crash-recovery report and unresolved decisions clearly.
            if (!preserveBanner)
            {
                var unchecked_ = status.Changes.Count(c => IsUnresolved(c.State) && !c.OtherAccount);
                if (Live && unchecked_ > 0) // a real engine re-checked them just now and could not
                    Banner = BannerView.Heads(Fmt.S("RecoveryUncheckedFormat", unchecked_));
                else if (status.Recovery is { InterruptedBatches: > 0 } rec)
                    Banner = BannerView.Heads(Fmt.S("RecoverySummaryFormat", rec.Summary));
                else if (status.Changes.Any(c => IsInterrupted(c.State) && !c.OtherAccount))
                    Banner = BannerView.Heads(Strings.Get("InterruptedBatch"));
                else if (status.NeedsDecisionCount > 0)
                    Banner = BannerView.Heads(Fmt.S("RecoveryNeedsDecisionFormat", status.NeedsDecisionCount));
                else if (Banner?.Message == Strings.Get("EngineUnavailable"))
                    Banner = null;
            }
        }
        catch (EngineUnavailableException)
        {
            Live = false;
            Unavailable = true;
            HasUnresolvedRecovery = false;
            NeedsDecisionCount = 0;
            Rows = [];
            Banner = null;
        }
        Loaded = true;
        Raise(nameof(EngineLabel));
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
            catch (EngineUnavailableException)
            {
                Banner = BannerView.Heads(Strings.Get("EngineUnavailable"));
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
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024L * 1024) return $"{bytes / 1024.0:0.#} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024):0.#} MB";
        return $"{bytes / (1024.0 * 1024 * 1024):0.##} GB";
    }

    private static bool IsInterrupted(WireChangeState s) => s is WireChangeState.Planned or WireChangeState.OriginalRecorded or WireChangeState.Applying or WireChangeState.Applied or WireChangeState.VerifyFailed;

    /// <summary>The engine could not resolve this change (it could not read the system): it can be checked again or kept as it is.</summary>
    private static bool IsUnresolved(WireChangeState s) => s is WireChangeState.OriginalRecorded or WireChangeState.Applying or WireChangeState.Applied or WireChangeState.VerifyFailed;

    private static bool IsNeedsDecision(WireChangeState s) => s is WireChangeState.Conflict or WireChangeState.VerifyFailed;

    private ChangeRowModel Row(ChangeRecord c, IReadOnlyDictionary<string, string> titles)
    {
        var offered = (Demo is not null || Live) && !c.OtherAccount;
        // M4: match the engine's exact Undo rule — only Verified or Conflict rows can be undone.
        var canUndo = offered && c.State is WireChangeState.Verified or WireChangeState.Conflict;
        // N1: every state that blocks a new apply has a way out. Retry reads the status again, which makes the engine re-check.
        var canKeep = offered && Demo is null && (c.State == WireChangeState.Conflict || IsUnresolved(c.State));
        var canRetry = offered && Demo is null && IsUnresolved(c.State);
        return new ChangeRowModel(
            c.ChangeId,
            titles.GetValueOrDefault(c.EntryId, c.EntryId),
            Strings.Get("ChangeState_" + c.State),
            c.OtherAccount ? Strings.Get("ChangeOtherAccountNote") : c.Note,
            IsInterrupted(c.State),
            canUndo,
            new RelayCommand(_ => _ = UndoAsync(c.ChangeId, false), _ => canUndo),
            ShowUndo: offered,
            NeedsDecision: IsNeedsDecision(c.State) && !c.OtherAccount,
            KeepCommand: new RelayCommand(_ => _ = KeepCurrentAsync(c.ChangeId), _ => canKeep),
            CanKeep: canKeep,
            RetryCommand: new RelayCommand(_ => _ = LoadAsync(startEngine: true), _ => canRetry),
            CanRetry: canRetry);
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
                Conflict = new ConflictModel(changeId, Strings.Get("ConflictTitle"), Strings.Get("ConflictBodyLive"), r.Explanation, Strings.Get("Verdict_Conflict"), IsAdvanced && Demo is not null);
                Banner = null;
            }
            else
            {
                var text = Fmt.S("UndoResultFormat", Strings.Get("Verdict_" + r.Verdict), r.Explanation) + (r.Recommendation is { Length: > 0 } rec ? " " + rec : "");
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
        catch (EngineUnavailableException)
        {
            Banner = BannerView.Heads(Strings.Get("EngineUnavailable"));
        }
    }
}
