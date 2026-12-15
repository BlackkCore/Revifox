using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows.Input;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Engine.Windows.V1;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed record UndoActionRow(
    string ActionId,
    string Title,
    string Source,
    string StateLabel,
    string ReversibilityLabel,
    string LastNote,
    string UpdatedLocal,
    bool CanUndo,
    bool IsConflict)
{
    public string UndoAccessibleName => $"{Strings.Get("UndoOneButton")} {Title}";
    public override string ToString() => Title;
}

public sealed record ProofReportRow(
    string ReportId,
    string CreatedLocal,
    string Summary,
    string DiskRecovered,
    string Counts)
{
    public override string ToString() => Summary;
}

/// <summary>
/// Tab 5 — Undo &amp; Proof:
/// Extremely simple, persistent, deduplicated action history (one row per distinct action, latest state only),
/// per-entry Undo + global Undo All / Revert All with external-edit conflict preservation,
/// plus persisted Scan &amp; Boost Before/After Proof reports.
/// </summary>
public sealed class UndoProofViewModel : ScreenViewModel
{
    private readonly Action _onHistoryChanged;
    private bool _isBusy;
    private string _statusMessage = "";

    public UndoProofViewModel(AppServices services) : base(services)
    {
        _statusMessage = Services.V1.JournalNotice ?? ""; // history that could not be trusted was kept aside: say so where the history is shown
        UndoOneCommand = new RelayCommand(p => { if (p is UndoActionRow row) _ = UndoOneAsync(row); }, _ => !IsBusy);
        UndoAllCommand = new RelayCommand(_ => _ = UndoAllAsync(), _ => !IsBusy && HasUndoableItems);
        RefreshCommand = new RelayCommand(_ => Reload(), _ => !IsBusy);

        _onHistoryChanged = () =>
        {
            var dispatcher = System.Windows.Application.Current?.Dispatcher;
            if (dispatcher is not null && !dispatcher.CheckAccess())
                dispatcher.BeginInvoke(Reload);
            else
                Reload();
        };
        Services.V1.HistoryChanged += _onHistoryChanged;
    }

    public override string Key => "undo";
    public override string Title => Strings.Get("NavUndoProof");
    public override SymbolRegular Symbol => SymbolRegular.History24;

    public ObservableCollection<UndoActionRow> Actions { get; } = [];
    public ObservableCollection<ProofReportRow> ProofReports { get; } = [];

    public ICommand UndoOneCommand { get; }
    public ICommand UndoAllCommand { get; }
    public ICommand RefreshCommand { get; }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (Set(ref _isBusy, value))
            {
                ((RelayCommand)UndoOneCommand).Changed();
                ((RelayCommand)UndoAllCommand).Changed();
                ((RelayCommand)RefreshCommand).Changed();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set { if (Set(ref _statusMessage, value)) Raise(nameof(HasStatusMessage)); }
    }
    public bool HasStatusMessage => !string.IsNullOrWhiteSpace(StatusMessage);
    public bool HasActions => Actions.Count > 0;
    public bool IsEmpty => Actions.Count == 0;
    public bool HasUndoableItems => Actions.Any(a => a.CanUndo);
    public bool HasProofReports => ProofReports.Count > 0;

    public override void Refresh() => Reload();

    // History stores the English title and source of the version that wrote it; tweaks and screen names are shown in the app language.
    private string ShownTitle(RevifoxActionRecord r) =>
        Services.Settings.Language == "fa" && r.ActionId.StartsWith("tweak.", StringComparison.Ordinal) && WinUtilTweakCatalog.FindById(r.ActionId["tweak.".Length..]) is { } t ? t.TitleFa : r.Title;

    private static string ShownSource(string source) => source switch
    {
        "Tweaks" => Strings.Get("NavTweaks"),
        "Apps" => Strings.Get("NavApps"),
        "Scan & Boost" => Strings.Get("NavScanBoost"),
        "Config & Updates" => Strings.Get("NavConfigUpdates"),
        _ => source,
    };

    public void Reload()
    {
        var rows = Services.V1.Journal.GetLatestActions();
        Actions.Clear();
        foreach (var r in rows)
        {
            var canUndo = r.State == ActionRecordState.Applied && r.Reversibility != ActionReversibility.NotReversible;
            var stateLabel = r.State switch
            {
                ActionRecordState.Applied => Strings.Get("UndoStateApplied"),
                ActionRecordState.Reverted => Strings.Get("UndoStateReverted"),
                ActionRecordState.Conflict => Strings.Get("UndoStateConflict"),
                ActionRecordState.NotReversible => Strings.Get("NotReversibleLabel"),
                _ => Strings.Get("UndoStateFailed"),
            };
            var revLabel = r.Reversibility switch
            {
                ActionReversibility.Reversible => Strings.Get("ReversibleLabel"),
                ActionReversibility.PartlyReversible => Strings.Get("PartlyReversibleLabel"),
                _ => Strings.Get("NotReversibleLabel"),
            };
            var timeStr = DateTimeOffset.TryParse(r.UpdatedUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dt)
                ? dt.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
                : r.UpdatedUtc;

            Actions.Add(new UndoActionRow(
                r.ActionId, ShownTitle(r), ShownSource(r.Source), stateLabel, revLabel, r.LastNote, timeStr,
                canUndo, r.State == ActionRecordState.Conflict));
        }

        var reports = Services.V1.Journal.GetScanReports();
        ProofReports.Clear();
        foreach (var rep in reports)
        {
            var timeStr = DateTimeOffset.TryParse(rep.CreatedUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dt)
                ? dt.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
                : rep.CreatedUtc;
            ProofReports.Add(new ProofReportRow(
                rep.ReportId,
                timeStr,
                rep.Summary,
                WinUtilTweakEngine.FormatBytes(rep.DiskSpaceRecoveredBytes),
                Strings.Format("ProofCounts", rep.SucceededCount, rep.FailedCount)));
        }

        Raise(nameof(HasActions));
        Raise(nameof(IsEmpty));
        Raise(nameof(HasUndoableItems));
        Raise(nameof(HasProofReports));
        ((RelayCommand)UndoAllCommand).Changed();
    }

    private async Task UndoOneAsync(UndoActionRow row)
    {
        if (IsBusy || !row.CanUndo) return;
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        try
        {
            var res = await Task.Run(() => Services.V1.Tweaks.UndoAction(row.ActionId));
            StatusMessage = $"{row.Title}: {res.Message}";
            Reload();
        }
        catch (Exception ex)
        {
            StatusMessage = $"{row.Title}: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task UndoAllAsync()
    {
        if (IsBusy) return;
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        try
        {
            var summary = await Task.Run(() => Services.V1.Tweaks.UndoAll());
            StatusMessage = Strings.Format("UndoAllSummary", summary.RestoredCount, summary.ConflictCount, summary.SkippedNonReversibleCount, summary.FailedCount);
            Reload();
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public override void Dispose()
    {
        Services.V1.HistoryChanged -= _onHistoryChanged;
        base.Dispose();
    }
}
