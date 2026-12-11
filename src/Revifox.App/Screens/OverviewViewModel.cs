using System.Windows.Input;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.App.Timeline;
using Revifox.Core;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

/// <summary>Diagnostics overview: the measurements behind the last scan. No score is shown.</summary>
public sealed class OverviewViewModel : ScreenViewModel
{
    private bool _hasScore, _noData;
    private IReadOnlyList<TileView> _tiles = [];
    private IReadOnlyList<GapView> _gaps = [];

    public OverviewViewModel(AppServices s) : base(s)
    {
        ReviewCommand = new RelayCommand(_ => Services.Navigate("home"));
        AllFindingsCommand = new RelayCommand(_ => Services.Navigate("findings"));
    }

    public override string Key => "overview";
    public override string Title => Strings.Get("NavOverview");
    public override SymbolRegular Symbol => SymbolRegular.DataBarVertical24;

    public ICommand ReviewCommand { get; }
    public ICommand AllFindingsCommand { get; }
    public FindingView? TopFinding { get; private set; }
    public bool HasTopFinding => TopFinding is not null;
    public bool AllClear { get; private set; }
    public bool TopActionable { get; private set; }

    public bool HasScore { get => _hasScore; private set => Set(ref _hasScore, value); }
    public bool NoData { get => _noData; private set => Set(ref _noData, value); }
    public IReadOnlyList<PartStatusRow> PartRows { get; private set; } = [];
    public MetricCardModel? StartupCard { get; private set; }
    public MetricCardModel? StorageCard { get; private set; }
    public MetricCardModel? MemoryCard { get; private set; }
    public IReadOnlyList<CountRowModel> Counts { get; private set; } = [];
    public bool HasCounts => Counts.Count > 0;
    public bool HasLower { get; private set; }
    public IReadOnlyList<BootPoint> HistoryPoints { get; private set; } = [];
    public double? HistoryMedian { get; private set; }
    public bool HistoryPreliminary { get; private set; }
    public bool ShowHistory { get; private set; }
    public string HistorySummary { get; private set; } = "";
    public string? HistoryMessage { get; private set; }
    public bool HasHistoryMessage => HistoryMessage is not null;
    public DateTime? HistoryStepTime { get; private set; }
    public int HistoryStepKind { get; private set; }
    public string HistoryStepTag { get; private set; } = "";
    public string HistoryEarlier { get; private set; } = "";
    public string HistoryRecent { get; private set; } = "";
    public bool HasStep => HistoryStepKind != 0;
    public string BasisShort { get; private set; } = "";

    public IReadOnlyList<TileView> Tiles { get => _tiles; private set { if (Set(ref _tiles, value)) Raise(nameof(HasTiles)); } }
    public IReadOnlyList<GapView> Gaps { get => _gaps; private set { if (Set(ref _gaps, value)) Raise(nameof(HasGaps)); } }
    public bool HasTiles => Tiles.Count > 0;
    public bool HasGaps => Gaps.Count > 0;
    public string LastScanText { get; private set; } = "";
    public string Headline { get; private set; } = "";

    public override void Refresh()
    {
        var m = Services.Data.LoadHome();
        Tiles = ScorePresenter.Tiles(m.Metrics);
        if (m.Score is { } sc)
        {
            BasisShort = ScorePresenter.BasisShort(sc.Result);
            Gaps = ScorePresenter.Gaps(sc.Result);
            HasScore = true;
            NoData = false;
        }
        else
        {
            BasisShort = ""; Gaps = []; HasScore = false; NoData = true;
        }
        var f = Services.Data.LoadFindings();
        var shown = f.NoScanYet ? [] : f.Findings.Where(x => x.Kind != FindingKind.DataGap).ToList();
        PartRows = m.Score is { } scan ? ScorePresenter.Status(scan.Result, shown) : [];
        BuildMeasurements(m, shown);
        TopFinding = shown.Count > 0 ? FindingPresenter.View(shown[0], IsAdvanced) : null;
        TopActionable = shown.Count > 0 && shown[0].Actionability == FindingActionability.Actionable;
        var partial = HomeViewModel.Missing(m.Score?.Result).Count > 0;
        AllClear = !f.NoScanYet && shown.Count == 0 && !partial;
        Headline = HomeViewModel.HeadlineFor(f.NoScanYet, shown.Count, partial);
        LastScanText = HomeViewModel.LastScanLine(m);
        foreach (var name in new[] { nameof(Headline), nameof(TopFinding), nameof(HasTopFinding), nameof(AllClear), nameof(TopActionable), nameof(LastScanText) }) Raise(name);
    }

    private void BuildMeasurements(HomeModel m, IReadOnlyList<Finding> shown)
    {
        TileView? Tile(string key) => m.Metrics.FirstOrDefault(x => x.Key == key) is { } f ? ScorePresenter.Tiles([f])[0] : null;
        double? Value(string key) => m.Metrics.FirstOrDefault(x => x.Key == key)?.Value;
        MetricCardModel Gap(string title, string reasonKey, SymbolRegular symbol) => new(title, "", "", null, null, false, "", null, Strings.Get(reasonKey), symbol);

        StartupCard = Tile(MetricKeys.BootSeconds) is { } boot
            ? new MetricCardModel(Strings.Get("CardStartup"), boot.Value, boot.Unit, boot.Spread, null, ScorePresenter.NeedsLook(shown, HealthScoreKind.Boot),
                "", boot.Evidence, null, SymbolRegular.Power24)
            : Gap(Strings.Get("CardStartup"), "GapBoot", SymbolRegular.Power24);

        var latency = Tile(MetricKeys.LatencyMs);
        StorageCard = Tile(MetricKeys.FreePercent) is { } free
            ? new MetricCardModel(Strings.Get("ScoreStorage"), free.Value, Strings.Get("StorageFreeUnit"), null, Value(MetricKeys.FreePercent), false,
                latency is null ? "" : Fmt.S("LatencyCaptionFormat", latency.Value, latency.Unit) + (latency.Spread is { } sp ? " " + sp : ""), free.Evidence, null, SymbolRegular.Database24)
            : Gap(Strings.Get("ScoreStorage"), "GapStorage", SymbolRegular.Database24);

        MemoryCard = Tile(MetricKeys.MemoryCommit) is { } memory
            ? new MetricCardModel(Strings.Get("ScoreMemoryPressure"), memory.Value, memory.Unit, memory.Spread, Value(MetricKeys.MemoryCommit),
                ScorePresenter.NeedsLook(shown, HealthScoreKind.MemoryPressure), memory.Label, memory.Evidence, null, SymbolRegular.DeveloperBoard24)
            : Gap(Strings.Get("ScoreMemoryPressure"), "GapMemoryPressure", SymbolRegular.DeveloperBoard24);

        Counts = [.. new[] { (Tile(MetricKeys.StartupItems), SymbolRegular.TaskListSquareLtr24), (Tile(MetricKeys.InstalledApps), SymbolRegular.Apps24) }
            .Where(x => x.Item1 is not null).Select(x => new CountRowModel(x.Item1!.Label, x.Item1.Value, x.Item1.Unit, x.Item1.Evidence, x.Item2))];
        HasLower = HasScore || m.Metrics.Count > 0;

        var timeline = HasLower ? Services.Data.LoadTimeline() : null;
        ShowHistory = timeline?.ShowChart == true;
        HistoryPoints = ShowHistory ? timeline!.ViewModel.Points : [];
        HistoryMedian = ShowHistory ? timeline!.ViewModel.MedianSeconds : null;
        HistoryPreliminary = ShowHistory && timeline!.ViewModel.MedianIsPreliminary;
        HistorySummary = ShowHistory ? timeline!.ChartSummary ?? "" : "";
        var step = ShowHistory ? timeline!.ViewModel.Entries.FirstOrDefault(e => e.Kind == TimelineEntryKind.StepChange)?.Step : null;
        HistoryStepTime = step?.Time.LocalDateTime;
        HistoryStepKind = step is null ? 0 : step.Direction == StepDirection.Degradation ? 1 : 2;
        HistoryStepTag = step is null ? "" : Strings.Get(step.Direction == StepDirection.Degradation ? "HistoryStepSlower" : "HistoryStepFaster");
        HistoryEarlier = step is null ? "" : Fmt.S("HistoryEarlierFormat", Fmt.Num(step.BeforeMedian));
        HistoryRecent = step is null ? "" : Fmt.S("HistoryRecentFormat", Fmt.Num(step.AfterMedian));
        HistoryMessage = HasLower && !ShowHistory ? timeline?.Message : null;
        foreach (var name in new[] { nameof(PartRows), nameof(BasisShort), nameof(StartupCard), nameof(StorageCard), nameof(MemoryCard), nameof(Counts), nameof(HasCounts), nameof(HasLower),
                     nameof(HistoryPoints), nameof(HistoryMedian), nameof(HistoryPreliminary), nameof(ShowHistory), nameof(HistorySummary), nameof(HistoryMessage), nameof(HasHistoryMessage), nameof(HistoryStepTime), nameof(HistoryStepKind), nameof(HistoryStepTag), nameof(HistoryEarlier), nameof(HistoryRecent), nameof(HasStep) })
            Raise(name);
    }
}
