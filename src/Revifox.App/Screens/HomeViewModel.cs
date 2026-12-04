using System.Globalization;
using System.IO;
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

/// <summary>A profile as a card. Choosing it only opens Review with that profile's fixes ticked: nothing runs until the user previews and approves.</summary>
public sealed record ProfileCardModel(string Id, string Title, string Body, string CountText, string ButtonName, ICommand ReviewCommand);

public sealed class HomeViewModel : ScreenViewModel
{
    private CancellationTokenSource? _cts;
    private double? _score;
    private double _uncertainty;
    private string _scoreText = "", _scoreSub = "", _scoreSummary = "", _basis = "", _scanStatus = "";
    private bool _hasScore, _isScanning, _noData;
    private BannerView? _banner;
    private IReadOnlyList<ContributionRow> _contributions = [];
    private IReadOnlyList<TileView> _tiles = [];
    private IReadOnlyList<GapView> _gaps = [];

    public HomeViewModel(AppServices s) : base(s)
    {
        ScanCommand = new RelayCommand(_ => _ = ScanAsync(), _ => !IsScanning);
        CancelCommand = new RelayCommand(_ => _cts?.Cancel(), _ => IsScanning);
        ReviewCommand = new RelayCommand(_ => Services.Navigate("review"));
        AllFindingsCommand = new RelayCommand(_ => Services.Navigate("findings"));
    }

    public override string Key => "home";
    public override string Title => Strings.Get("NavHome");
    public override SymbolRegular Symbol => SymbolRegular.Home24;

    public RelayCommand ScanCommand { get; }
    public RelayCommand CancelCommand { get; }

    public double? Score { get => _score; private set => Set(ref _score, value); }
    public double Uncertainty { get => _uncertainty; private set => Set(ref _uncertainty, value); }
    public string ScoreText { get => _scoreText; private set => Set(ref _scoreText, value); }
    public string ScoreSub { get => _scoreSub; private set => Set(ref _scoreSub, value); }
    public string ScoreSummary { get => _scoreSummary; private set => Set(ref _scoreSummary, value); }
    public string Basis { get => _basis; private set => Set(ref _basis, value); }
    public bool HasScore { get => _hasScore; private set => Set(ref _hasScore, value); }
    public bool NoData { get => _noData; private set => Set(ref _noData, value); }
    public bool IsScanning { get => _isScanning; private set { if (Set(ref _isScanning, value)) { ScanCommand.Changed(); CancelCommand.Changed(); } } }
    public string ScanStatus { get => _scanStatus; private set => Set(ref _scanStatus, value); }
    public BannerView? Banner { get => _banner; private set => Set(ref _banner, value); }
    public IReadOnlyList<ContributionRow> Contributions { get => _contributions; private set => Set(ref _contributions, value); }
    public IReadOnlyList<TileView> Tiles { get => _tiles; private set { if (Set(ref _tiles, value)) Raise(nameof(HasTiles)); } }
    public IReadOnlyList<GapView> Gaps { get => _gaps; private set { if (Set(ref _gaps, value)) Raise(nameof(HasGaps)); } }
    public bool HasTiles => Tiles.Count > 0;
    public bool HasGaps => Gaps.Count > 0;
    public string LastScanText { get; private set; } = "";

    public string Headline { get; private set; } = "";
    public FindingView? TopFinding { get; private set; }
    public bool HasTopFinding => TopFinding is not null;
    public bool AllClear { get; private set; }
    public bool CanReview { get; private set; }
    public ICommand ReviewCommand { get; }
    public ICommand AllFindingsCommand { get; }
    public IReadOnlyList<ProfileCardModel> Profiles { get; private set; } = [];
    public bool HasProfiles => Profiles.Count > 0;
    public bool TopActionable { get; private set; }

    public IReadOnlyList<DialPart> Parts { get; private set; } = ScorePresenter.EmptyParts();
    public string ScoreSpread { get; private set; } = "";
    public IReadOnlyList<PartStatusRow> PartRows { get; private set; } = [];
    public MetricCardModel? StartupCard { get; private set; }
    public MetricCardModel? StorageCard { get; private set; }
    public MetricCardModel? MemoryCard { get; private set; }
    public IReadOnlyList<CountRowModel> Counts { get; private set; } = [];
    public bool HasCounts => Counts.Count > 0;
    public bool HasLower { get; private set; }
    public string GapsNote { get; private set; } = "";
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

    private bool _detailsOpen;
    public bool IsDetailsOpen { get => _detailsOpen; set => Set(ref _detailsOpen, value); }

    public override void Refresh()
    {
        var m = Services.Data.LoadHome();
        Tiles = ScorePresenter.Tiles(m.Metrics);
        if (m.Score is { } sc)
        {
            var r = sc.Result;
            Score = r.Overall;
            Uncertainty = r.Uncertainty ?? 0;
            ScoreText = ScorePresenter.Overall(r);
            ScoreSub = Strings.Get("ScoreOutOf");
            ScoreSummary = ScorePresenter.Summary(r);
            Basis = ScorePresenter.Basis(r);
            BasisShort = ScorePresenter.BasisShort(r);
            Contributions = ScorePresenter.Rows(r, IsAdvanced);
            Gaps = ScorePresenter.Gaps(r);
            Parts = ScorePresenter.Parts(r);
            PartRows = ScorePresenter.Status(r);
            ScoreSpread = r.Overall is not null && r.Uncertainty is > 0 ? Fmt.S("ScoreSpreadFormat", Fmt.Num(r.Uncertainty.Value)) : "";
            HasScore = true;
            NoData = false;
        }
        else
        {
            Score = null; Uncertainty = 0; ScoreText = Strings.Get("ScoreNone"); ScoreSub = ""; ScoreSummary = Strings.Get("ScoreNoneSummary"); Basis = "";
            Contributions = []; Gaps = []; HasScore = false; NoData = true;
            Parts = ScorePresenter.EmptyParts(); PartRows = []; ScoreSpread = ""; BasisShort = "";
        }
        BuildMeasurements(m);
        var profiles = Services.Data.LoadProfiles();
        Profiles = profiles.CatalogAvailable
            ? [.. profiles.Profiles.Select(p => new ProfileCardModel(p.Id, p.Title, p.Body, Fmt.S("ProfileCountFormat", p.EntryIds.Count), Strings.Get("ButtonProfileReview") + ": " + p.Title,
                new RelayCommand(_ => { Services.PendingReview = new ReviewHandoff(p.EntryIds, []); Services.Navigate("review"); })))]
            : [];
        Raise(nameof(Profiles)); Raise(nameof(HasProfiles));

        var f = Services.Data.LoadFindings();
        var shown = f.NoScanYet ? [] : f.Findings.Where(x => x.Kind != FindingKind.DataGap).ToList();
        TopFinding = shown.Count > 0 ? FindingPresenter.View(shown[0], IsAdvanced) : null;
        CanReview = shown.Any(x => x.Actionability == FindingActionability.Actionable);
        TopActionable = shown.Count > 0 && shown[0].Actionability == FindingActionability.Actionable;
        AllClear = !f.NoScanYet && shown.Count == 0;
        Headline = f.NoScanYet ? Strings.Get("HomeHeadlineNoScan") : shown.Count switch { 0 => Strings.Get("HomeHeadlineClear"), 1 => Strings.Get("HomeHeadlineOne"), var n => Fmt.S("HomeHeadlineMany", n) };
        foreach (var name in new[] { nameof(Headline), nameof(TopFinding), nameof(HasTopFinding), nameof(AllClear), nameof(CanReview), nameof(TopActionable) }) Raise(name);

        LastScanText = m.LastScanUtc is { } at ? Fmt.S("LastScanFormat", at.ToLocalTime().ToString("g", CultureInfo.CurrentCulture)) : Strings.Get("LastScanNever");
        Raise(nameof(LastScanText));
        Banner = m.DatabaseError ? BannerView.Problem(Strings.Get("DatabaseError"))
            : TimelineScreen.BannerFor(m.LastRun, messageSaysSo: false) is { } text ? BannerView.Heads(text)
            : null;
    }

    private void BuildMeasurements(HomeModel m)
    {
        TileView? Tile(string key) => m.Metrics.FirstOrDefault(x => x.Key == key) is { } f ? ScorePresenter.Tiles([f])[0] : null;
        double? Value(string key) => m.Metrics.FirstOrDefault(x => x.Key == key)?.Value;
        HealthSubScore? Sub(HealthScoreKind kind) => m.Score?.Result.SubScores.FirstOrDefault(s => s.Kind == kind);
        MetricCardModel Gap(string title, string reasonKey, SymbolRegular symbol) => new(title, "", "", null, null, false, "", null, Strings.Get(reasonKey), symbol);

        var bootSub = Sub(HealthScoreKind.Boot);
        StartupCard = Tile(MetricKeys.BootSeconds) is { } boot
            ? new MetricCardModel(Strings.Get("CardStartup"), boot.Value, boot.Unit, boot.Spread, bootSub?.Score, ScorePresenter.StatusOf(bootSub?.Score) == PartStatus.NeedsLook,
                bootSub?.Score is { } bs ? Fmt.S("StartupScoreCaption", bs) : "", boot.Evidence, null, SymbolRegular.Power24)
            : Gap(Strings.Get("CardStartup"), "GapBoot", SymbolRegular.Power24);

        var latency = Tile(MetricKeys.LatencyMs);
        StorageCard = Tile(MetricKeys.FreePercent) is { } free
            ? new MetricCardModel(Strings.Get("ScoreStorage"), free.Value, Strings.Get("StorageFreeUnit"), null, Value(MetricKeys.FreePercent), false,
                latency is null ? "" : Fmt.S("LatencyCaptionFormat", latency.Value, latency.Unit) + (latency.Spread is { } sp ? " " + sp : ""), free.Evidence, null, SymbolRegular.Database24)
            : Gap(Strings.Get("ScoreStorage"), "GapStorage", SymbolRegular.Database24);

        var memorySub = Sub(HealthScoreKind.MemoryPressure);
        MemoryCard = memorySub?.Score is { } ms
            ? new MetricCardModel(Strings.Get("ScoreMemoryPressure"), Fmt.Num(ms), Strings.Get("ScoreOutOf"), null, ms, ScorePresenter.StatusOf(ms) == PartStatus.NeedsLook,
                Fmt.S("WeightFormat", memorySub.Weight), Present.Evidence(EvidenceBasis.Measured), null, SymbolRegular.DeveloperBoard24)
            : Gap(Strings.Get("ScoreMemoryPressure"), "GapMemoryPressure", SymbolRegular.DeveloperBoard24);

        Counts = [.. new[] { (Tile(MetricKeys.StartupItems), SymbolRegular.TaskListSquareLtr24), (Tile(MetricKeys.InstalledApps), SymbolRegular.Apps24) }
            .Where(x => x.Item1 is not null).Select(x => new CountRowModel(x.Item1!.Label, x.Item1.Value, x.Item1.Unit, x.Item1.Evidence, x.Item2))];
        HasLower = HasScore || m.Metrics.Count > 0;
        GapsNote = Gaps.Count > 0 ? Fmt.S("GapsNoteFormat", string.Join(", ", Gaps.Select(g => g.Label))) : "";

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
        foreach (var name in new[] { nameof(Parts), nameof(ScoreSpread), nameof(PartRows), nameof(BasisShort), nameof(StartupCard), nameof(StorageCard), nameof(MemoryCard), nameof(Counts), nameof(HasCounts), nameof(HasLower),
                     nameof(GapsNote), nameof(HistoryPoints), nameof(HistoryMedian), nameof(HistoryPreliminary), nameof(ShowHistory), nameof(HistorySummary), nameof(HistoryMessage), nameof(HasHistoryMessage), nameof(HistoryStepTime), nameof(HistoryStepKind), nameof(HistoryStepTag), nameof(HistoryEarlier), nameof(HistoryRecent), nameof(HasStep) })
            Raise(name);
    }

    public async Task ScanAsync()
    {
        if (IsScanning) return;
        using var cts = _cts = new CancellationTokenSource();
        IsScanning = true;
        ScanStatus = Strings.Get(Services.Data.Source == DataSource.Fixture ? "ScanRunningSimulated" : "ScanRunning");
        try
        {
            var outcome = await Services.Data.ScanAsync(new Progress<string>(step => ScanStatus = Fmt.Has("ScanStep_" + Fmt.Key(step)) ? Strings.Get("ScanStep_" + Fmt.Key(step)) : Strings.Get("ScanRunning")), cts.Token);
            Refresh();
            var missing = outcome.Items.Count(i => i.Status == Diagnostics.ScanItemStatus.Missing);
            Banner = missing == 0
                ? BannerView.Good(Strings.Get(outcome.Simulated ? "ScanDoneSimulated" : "ScanDone"))
                : BannerView.Heads(Fmt.S("ScanDoneMissing", missing, outcome.Items.Count));
            ScanStatus = "";
        }
        catch (OperationCanceledException)
        {
            ScanStatus = "";
            Banner = BannerView.Note(Strings.Get("ScanCancelled"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
        {
            ScanStatus = "";
            Banner = BannerView.Problem(Strings.Get("ScanFailed"));
        }
        finally
        {
            IsScanning = false;
            _cts = null;
        }
    }
}
