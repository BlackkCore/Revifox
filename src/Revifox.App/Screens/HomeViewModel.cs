using System.Globalization;
using System.IO;
using System.Windows.Input;
using System.Windows.Threading;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Diagnostics;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

/// <summary>A quick setup. Choosing it only ticks its changes on Home: nothing runs until the user presses Optimize and approves.</summary>
public sealed record ProfileCardModel(string Id, string Title, string Body, string CountText, string ButtonName, ICommand ReviewCommand)
{
    public override string ToString() => Title;
}

/// <summary>One eligible startup optimization candidate surfaced on Home with explanation, scope, trade-off and explicit select/deselect.</summary>
public sealed class HomeStartupCandidateModel : Observable
{
    public override string ToString() => CheckName;
    private bool _isChecked;
    private readonly Action _changed;

    public HomeStartupCandidateModel(
        string plainName,
        string name,
        string scopeText,
        string reason,
        string tradeOff,
        bool recommended,
        string statusTag,
        string? catalogEntryId,
        StartupSelection? selection,
        bool initialChecked,
        Action changed)
    {
        PlainName = plainName;
        Name = name;
        ScopeText = scopeText;
        Reason = reason;
        TradeOff = tradeOff;
        Recommended = recommended;
        StatusTag = statusTag;
        CatalogEntryId = catalogEntryId;
        Selection = selection;
        _isChecked = initialChecked;
        _changed = changed;
    }

    public string PlainName { get; }
    public string Name { get; }
    public string ScopeText { get; }
    public string Reason { get; }
    public string TradeOff { get; }
    public bool Recommended { get; }
    public string StatusTag { get; }
    public string? CatalogEntryId { get; }
    public StartupSelection? Selection { get; }
    public bool CanPick => CatalogEntryId is not null || Selection is not null;
    public string CheckName => ScopeText.Length > 0 ? $"{Name}, {ScopeText}. {StatusTag}" : $"{Name}. {StatusTag}";
    /// <summary>A startup item says what changes; other changes show their current and new values in the preview.</summary>
    public bool IsStartup => Selection is not null || ScopeText.Length > 0;
    public bool IsChecked { get => _isChecked; set { if (CanPick && Set(ref _isChecked, value)) _changed(); } }
}

/// <summary>One step of Scan, Select, Optimize, Results, Undo, with where the user is.</summary>
public sealed record JourneyStep(int Number, string Label, bool IsCurrent, bool IsDone)
{
    public override string ToString() => AutomationName;
    public string AutomationName => IsCurrent ? Fmt.S("JourneyCurrentFormat", Number, Label) : Fmt.S("JourneyStepFormat", Number, Label);
}

public sealed record SystemRow(string Label, string Value)
{
    public override string ToString() => $"{Label}: {Value}";
}

/// <summary>What the last look at this PC supports saying. Catalog trouble and diagnosis-only mode are separate facts shown beside it.</summary>
public enum ScanState { NotScanned, Scanning, Findings, Clear, Partial, Cancelled, Stale, Failed }

/// <summary>One real stage of the running or last scan.</summary>
public sealed record ScanStageRow(string Id, string Label, string StateText, SymbolRegular Symbol, ScanStageStatus? Status)
{
    public override string ToString() => $"{Label}: {StateText}";
}

public sealed class HomeViewModel : ScreenViewModel
{
    private static readonly HealthScoreKind[] DeepOnly = [HealthScoreKind.Responsiveness, HealthScoreKind.MemoryPressure, HealthScoreKind.BackgroundLoad];

    private IReadOnlyList<SystemFact> _facts = [];
    private ScanState? _attempt;
    private ScanState _state;
    private IReadOnlyList<Finding> _shown = [];
    private IReadOnlyList<string> _incompleteStages = [];
    private IReadOnlyList<ScanStageRow> _stages = [];
    private bool _catalogRejected, _catalogAvailable = true, _disposed, _graphicsRequested;
    private string _graphics = "", _elapsedText = "";
    private CancellationTokenSource? _cts;
    private string _scanStatus = "";
    private bool _isScanning, _noData, _clearing;
    private BannerView? _banner;
    private IReadOnlyList<HomeStartupCandidateModel> _startupCandidates = [], _picked = [];
    private int _pendingResultsCount, _completedOutcomesCount;
    private string _optimizationStatusSummary = "";

    public HomeViewModel(AppServices s) : base(s)
    {
        Optimizer = new ReviewViewModel(s);
        Optimizer.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(ReviewViewModel.HasPlan) or nameof(ReviewViewModel.HasApplied) or nameof(ReviewViewModel.Busy) or nameof(ReviewViewModel.UndoRequested)) BuildJourney();
            if (e.PropertyName == nameof(ReviewViewModel.Busy)) OptimizeSelectedCommand!.Changed();
        };
        Optimizer.Applied += OnApplied;
        ScanCommand = new RelayCommand(_ => _ = ScanAsync(ScanMode.Quick), _ => !IsScanning);
        DeepScanCommand = new RelayCommand(_ => _ = ScanAsync(ScanMode.Deep), _ => !IsScanning);
        CancelCommand = new RelayCommand(_ => _cts?.Cancel(), _ => IsScanning);
        AllFindingsCommand = new RelayCommand(_ => Services.Navigate("findings"));
        LibraryCommand = new RelayCommand(_ => Services.Navigate("library"));
        OptimizeSelectedCommand = new RelayCommand(_ => _ = OptimizeSelectedAsync(), _ => SelectedCount > 0 && !DiagnosisOnly && !Optimizer.Busy);
        DiscardCommand = new RelayCommand(_ => Optimizer.Discard());
        ViewResultsCommand = new RelayCommand(_ => Services.Navigate("results"));
        ViewChangesCommand = new RelayCommand(_ => { Optimizer.UndoRequested = Optimizer.HasApplied; Services.Navigate("changes"); });
    }

    public override string Key => "home";
    public override string Title => Strings.Get("NavHome");
    public override SymbolRegular Symbol => SymbolRegular.Home24;

    /// <summary>Preflight, protected apply and their outcomes.</summary>
    public ReviewViewModel Optimizer { get; }

    public RelayCommand ScanCommand { get; }
    public RelayCommand DeepScanCommand { get; }
    public RelayCommand CancelCommand { get; }
    public RelayCommand OptimizeSelectedCommand { get; }
    public ICommand DiscardCommand { get; }
    public ICommand LibraryCommand { get; }
    public ICommand AllFindingsCommand { get; }
    public RelayCommand ViewResultsCommand { get; }
    public RelayCommand ViewChangesCommand { get; }

    public Diagnostics.ScanMode LastScanMode { get; private set; } = Diagnostics.ScanMode.Quick;
    public IReadOnlyList<string> DeferredStages { get; private set; } = [];
    public bool LastScanHitDeadline { get; private set; }

    private bool DiagnosisOnly => Services.DiagnosisOnly || Services.Engine.IsDiagnosisOnly;

    public IReadOnlyList<HomeStartupCandidateModel> StartupCandidates { get => _startupCandidates; private set { if (Set(ref _startupCandidates, value)) { Raise(nameof(HasStartupCandidates)); RaiseSelection(); } } }
    public bool HasStartupCandidates => StartupCandidates.Count > 0;
    /// <summary>Changes the user brought here from a finding, a quick setup, the Library or an imported file.</summary>
    public IReadOnlyList<HomeStartupCandidateModel> Picked { get => _picked; private set { if (Set(ref _picked, value)) { Raise(nameof(HasPicked)); RaiseSelection(); } } }
    public bool HasPicked => Picked.Count > 0;
    public bool HasAnyChange => HasStartupCandidates || HasPicked;
    private IEnumerable<HomeStartupCandidateModel> AllChanges => StartupCandidates.Concat(Picked);
    public int SelectedCount => AllChanges.Count(c => c.IsChecked);
    public string SelectedText => Fmt.S("HomeStartupSelectedFormat", SelectedCount);
    public string ModeNote => Services.DiagnosisOnly ? Strings.Get("ReviewDiagnosisOnlyNote") : Services.PortableNoteKey is { } key ? Strings.Get(key) : "";

    public int PendingResultsCount { get => _pendingResultsCount; private set { if (Set(ref _pendingResultsCount, value)) Raise(nameof(HasOptimizationActivity)); } }
    public int CompletedOutcomesCount { get => _completedOutcomesCount; private set { if (Set(ref _completedOutcomesCount, value)) Raise(nameof(HasOptimizationActivity)); } }
    public bool HasOptimizationActivity => PendingResultsCount > 0 || CompletedOutcomesCount > 0;
    public string OptimizationStatusSummary { get => _optimizationStatusSummary; private set => Set(ref _optimizationStatusSummary, value); }

    public bool NoData { get => _noData; private set => Set(ref _noData, value); }
    public bool IsScanning { get => _isScanning; private set { if (Set(ref _isScanning, value)) { ScanCommand.Changed(); DeepScanCommand.Changed(); CancelCommand.Changed(); } } }

    public ScanState State { get => _state; private set => Set(ref _state, value); }
    private bool CatalogOk => _catalogAvailable;
    public string CatalogProblem => CatalogOk ? "" : Strings.Get(_catalogRejected ? "ScanCatalogRejected" : "ScanCatalogMissing");
    /// <summary>Areas the latest scan should have measured and did not.</summary>
    public IReadOnlyList<GapView> NotMeasured { get; private set; } = [];
    public bool HasNotMeasured => NotMeasured.Count > 0 && !IsScanning;
    public IReadOnlyList<ScanStageRow> Stages { get => _stages; private set { if (Set(ref _stages, value)) Raise(nameof(ShowStages)); } }
    public bool ShowStages => Stages.Count > 0 && (IsScanning || State is ScanState.Cancelled or ScanState.Failed || _incompleteStages.Count > 0);
    public string ElapsedText { get => _elapsedText; private set => Set(ref _elapsedText, value); }
    /// <summary>Scanning is the next step: Quick scan is then the accent button.</summary>
    public bool ScanIsNext => State is ScanState.NotScanned or ScanState.Stale or ScanState.Cancelled or ScanState.Failed;
    /// <summary>Nothing to read yet, or a scan under way: the page is about the scan itself.</summary>
    public bool ShowIntro => ScanIsNext || IsScanning;
    /// <summary>Levels, suggestions and Optimize appear once there is something to base them on, or the user brought a change here.</summary>
    public bool ShowChoices => !NoData || HasPicked || Optimizer.HasPlan || HasStartupCandidates;

    public string ScanTitle => State switch
    {
        ScanState.NotScanned => Strings.Get("ScanReadyTitle"),
        ScanState.Scanning => Strings.Get("ScanRunningTitle"),
        ScanState.Findings => HeadlineFor(false, _shown.Count),
        ScanState.Clear => Strings.Get(CatalogOk ? "HomeHeadlineClear" : "ScanCompleteTitle"),
        ScanState.Partial => Strings.Get("ScanPartialTitle"),
        ScanState.Cancelled => Strings.Get("ScanCancelledTitle"),
        ScanState.Stale => Strings.Get("ScanStaleTitle"),
        _ => Strings.Get("ScanFailedTitle"),
    };

    public string ScanBody => State switch
    {
        ScanState.NotScanned => Strings.Get("ScanReadyBody"),
        ScanState.Scanning => ScanStatus,
        ScanState.Findings => _shown.Count(f => f.Actionability == FindingActionability.Actionable) is var n and > 0 ? Fmt.S("ScanFindingsBodyFormat", n) : Strings.Get("ScanFindingsInfoBody"),
        ScanState.Clear => Strings.Get(CatalogOk ? "HomeClearBody" : "ScanNoCatalogBody"),
        ScanState.Partial => Strings.Get("ScanPartialBody"),
        ScanState.Cancelled => Strings.Get("ScanCancelledBody"),
        ScanState.Stale => Strings.Get("ScanStaleBody"),
        _ => Strings.Get("ScanFailed"),
    };

    public string CategoriesText => State is ScanState.Findings or ScanState.Stale
        ? string.Join("  ·  ", new[] { (FindingActionability.Actionable, "GroupFixable"), (FindingActionability.HardwareAdvice, "GroupAdvice"), (FindingActionability.DiagnosisOnly, "GroupInfo") }
            .Select(g => (Key: g.Item2, Count: _shown.Count(f => f.Actionability == g.Item1))).Where(g => g.Count > 0).Select(g => string.Create(CultureInfo.CurrentCulture, $"{Strings.Get(g.Key)}: {g.Count}")))
        : "";
    public string ScanStatus { get => _scanStatus; private set => Set(ref _scanStatus, value); }
    public BannerView? Banner { get => _banner; private set => Set(ref _banner, value); }
    public string LastScanText { get; private set; } = "";
    public FindingView? TopFinding { get; private set; }
    public bool HasTopFinding => TopFinding is not null && !IsScanning;
    public IReadOnlyList<ProfileCardModel> Profiles { get; private set; } = [];
    public bool HasProfiles => Profiles.Count > 0;
    public IReadOnlyList<SystemRow> SystemRows { get; private set; } = [];
    public IReadOnlyList<JourneyStep> Journey { get; private set; } = [];

    // ---- level and priorities: the user's intent, used by recommendations and by the engine's safe plan
    private UserIntentProfileV1 Intent => Services.Settings.Optimization;

    private void SetIntent(UserIntentProfileV1 next)
    {
        if (next == Intent) return;
        Services.Settings.Optimization = next;
        Optimizer.Discard();
        Refresh();
    }

    private void SetLevel(bool on, OptimizationProfileLevel level) { if (on) SetIntent(Intent with { ProfileLevel = level }); }
    public bool LevelConservative { get => Intent.ProfileLevel == OptimizationProfileLevel.Conservative; set => SetLevel(value, OptimizationProfileLevel.Conservative); }
    public bool LevelBalanced { get => Intent.ProfileLevel == OptimizationProfileLevel.Balanced; set => SetLevel(value, OptimizationProfileLevel.Balanced); }
    public bool LevelAggressive { get => Intent.ProfileLevel == OptimizationProfileLevel.Aggressive; set => SetLevel(value, OptimizationProfileLevel.Aggressive); }
    public string LevelHelp => Strings.Get("LevelHelp_" + Intent.ProfileLevel);
    public bool PrioritizeResponsiveness { get => Intent.PrioritizeResponsiveness; set => SetIntent(Intent with { PrioritizeResponsiveness = value }); }
    public bool PrioritizeGaming { get => Intent.PrioritizeGaming; set => SetIntent(Intent with { PrioritizeGaming = value }); }
    public bool PrioritizeProductivity { get => Intent.PrioritizeProductivity; set => SetIntent(Intent with { PrioritizeProductivity = value }); }
    public bool PrioritizeBattery { get => Intent.PrioritizeBattery; set => SetIntent(Intent with { PrioritizeBattery = value }); }

    internal static string HeadlineFor(bool noScanYet, int findings, bool partial = false) =>
        noScanYet ? Strings.Get("HomeHeadlineNoScan") : findings switch { 0 => Strings.Get(partial ? "ScanPartialTitle" : "HomeHeadlineClear"), 1 => Strings.Get("HomeHeadlineOne"), var n => Fmt.S("HomeHeadlineMany", n) };

    /// <summary>What the stored scan lacks. A quick scan leaves the three deep-only areas out by design, so they do not count against it.</summary>
    internal static IReadOnlyList<GapView> Missing(HealthScoreResult? result)
    {
        if (result is null) return [];
        var none = result.SubScores.Where(s => s.Score is null).Select(s => s.Kind).ToList();
        if (DeepOnly.All(none.Contains)) none = [.. none.Except(DeepOnly)];
        return [.. none.Select(k => new GapView(Strings.Get("Score" + k), Strings.Get("Gap" + k)))];
    }

    internal static string LastScanLine(HomeModel m) =>
        m.LastScanUtc is { } at ? Fmt.S("LastScanFormat", at.ToLocalTime().ToString("g", CultureInfo.CurrentCulture)) : Strings.Get("LastScanNever");

    /// <summary>Everything Home reads from disk, registry and the engine's stores, gathered on a worker so the window never waits on it.</summary>
    private sealed record HomeRead(HomeModel Home, ProfilesModel Profiles, FindingsModel Findings, ReviewModel Review, IReadOnlyList<SystemFact> Facts, StartupModel Startup, ResultsModel Results);

    private int _readGeneration;

    private HomeRead Read() => new(Services.Data.LoadHome(), Services.Data.LoadProfiles(), Services.Data.LoadFindings(), Services.Data.LoadReview(),
        Services.Data.LoadSystemFacts(), Services.Data.LoadStartup(), Services.Data.LoadResults());

    /// <summary>Sample data is immediate; real data is read on a worker and applied here, and a newer read (or closing the page) drops an older one.</summary>
    public override void Refresh() => _ = ReloadAsync();

    private Task ReloadAsync()
    {
        if (Services.Data.Source != DataSource.Fixture) return RefreshAsync();
        Apply(Read());
        return Task.CompletedTask;
    }

    public async Task RefreshAsync()
    {
        var generation = ++_readGeneration;
        HomeRead? read = null;
        try { read = await Task.Run(Read); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException or System.Runtime.InteropServices.COMException) { } // keep what is shown; the next refresh tries again
        if (_disposed || generation != _readGeneration || read is null) return;
        Apply(read);
    }

    private void Apply(HomeRead read)
    {
        var before = SelectionKeys();
        var m = read.Home;
        NoData = m.Score is null;
        var profiles = read.Profiles;
        Profiles = profiles.CatalogAvailable
            ? [.. profiles.Profiles.Select(p => new ProfileCardModel(p.Id, p.Title, p.Body, Fmt.S("ProfileCountFormat", p.EntryIds.Count), Strings.Get("ButtonProfileReview") + ": " + p.Title,
                new RelayCommand(_ => Add(new ReviewHandoff(p.EntryIds, [])))))]
            : [];

        var f = read.Findings;
        _shown = f.NoScanYet ? [] : f.Findings.Where(x => x.Kind != FindingKind.DataGap).ToList();
        TopFinding = _shown.Count > 0 ? FindingPresenter.View(_shown[0], IsAdvanced) : null;
        var review = read.Review;
        (_catalogAvailable, _catalogRejected) = (review.CatalogAvailable, review.CatalogRejected);
        NotMeasured = Missing(m.Score?.Result);
        State = IsScanning ? ScanState.Scanning
            : _attempt ?? (m.Score is null && _shown.Count == 0 ? (m.DatabaseError ? ScanState.Failed : ScanState.NotScanned)
                : m.Stale ? ScanState.Stale
                : _shown.Count > 0 ? ScanState.Findings
                : NotMeasured.Count > 0 || _incompleteStages.Count > 0 ? ScanState.Partial
                : ScanState.Clear);
        LastScanText = LastScanLine(m);
        _facts = read.Facts;
        BuildSystemRows();
        if (!_graphicsRequested) { _graphicsRequested = true; _ = LoadGraphicsAsync(); }
        Banner = m.DatabaseError ? BannerView.Problem(Strings.Get("DatabaseError"))
            : TimelineScreen.BannerFor(m.LastRun, messageSaysSo: false) is { } text ? BannerView.Heads(text)
            : null;
        RefreshStartupCandidates(read.Startup);
        // Something protected since it was picked leaves the list.
        if (Picked.Any(IsProtected)) Picked = [.. Picked.Where(c => !IsProtected(c))];
        // A reload that changes what is ticked makes anything planned for the old ticks stale.
        if (!before.SetEquals(SelectionKeys())) Optimizer.Discard();
        RefreshActivity(read.Results);
        if (Services.PendingReview is { } handoff) { Services.PendingReview = null; Add(handoff); }
        BuildJourney();
        RaiseScan();
        foreach (var name in new[] { nameof(Profiles), nameof(HasProfiles), nameof(TopFinding), nameof(LastScanText),
                     nameof(ModeNote), nameof(LevelConservative), nameof(LevelBalanced), nameof(LevelAggressive), nameof(LevelHelp), nameof(PrioritizeResponsiveness), nameof(PrioritizeGaming),
                     nameof(PrioritizeProductivity), nameof(PrioritizeBattery) })
            Raise(name);
    }

    private void RaiseScan()
    {
        foreach (var name in new[] { nameof(ScanTitle), nameof(ScanBody), nameof(CategoriesText), nameof(CatalogProblem), nameof(NotMeasured), nameof(HasNotMeasured), nameof(ShowStages),
                     nameof(ScanIsNext), nameof(ShowIntro), nameof(ShowChoices), nameof(HasTopFinding) })
            Raise(name);
    }

    // Select needs something to select: a recommendation, or the user's own pick. A stored scan, a catalog or a listed manual item is not enough.
    private int CurrentStep()
    {
        if (IsScanning) return 1;
        if (Optimizer.HasApplied) return Optimizer.UndoRequested ? 5 : 4;
        if (Optimizer.Busy || Optimizer.HasPlan) return 3;
        var choosing = HasPicked || SelectedCount > 0;
        if (!choosing && ScanIsNext) return 1;
        if (DiagnosisOnly) return 0;
        return choosing || StartupCandidates.Any(c => c.Recommended) || (CatalogOk && State == ScanState.Findings && _shown.Any(f => f.Actionability == FindingActionability.Actionable)) ? 2 : 0;
    }

    private void BuildJourney()
    {
        var current = CurrentStep();
        var scanned = !NoData && State is not (ScanState.Scanning or ScanState.Stale);
        Journey = [.. new[] { "JourneyScan", "JourneySelect", "JourneyOptimize", "JourneyResults", "JourneyUndo" }
            .Select((key, i) => new JourneyStep(i + 1, Strings.Get(key), i + 1 == current, i == 0 ? current != 1 && scanned : i + 1 < current))];
        Raise(nameof(Journey));
    }

    private void BuildSystemRows()
    {
        var rows = _facts.Select(s => new SystemRow(Strings.Get(s.LabelKey), s.Value)).ToList();
        if (_graphics.Length > 0) rows.Insert(Math.Min(2, rows.Count), new SystemRow(Strings.Get("SystemGraphics"), _graphics));
        SystemRows = rows;
        Raise(nameof(SystemRows));
    }

    // The adapter list is a slower read, so it joins the other facts when it arrives.
    private async Task LoadGraphicsAsync()
    {
        string names;
        try { names = await Task.Run(() => string.Join(", ", Services.Data.LoadHardware().Gpus.Select(g => g.Description).Distinct())); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.Runtime.InteropServices.COMException) { return; }
        if (_disposed || names.Length == 0) return;
        _graphics = names;
        BuildSystemRows();
    }

    private void RefreshStartupCandidates(StartupModel startup)
    {
        static string Identity(string? entryId, StartupSelection? selection) => entryId + "|" + selection?.Token;
        var previousChecked = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (var c in _startupCandidates) previousChecked[Identity(c.CatalogEntryId, c.Selection)] = c.IsChecked;
        var candidates = new List<HomeStartupCandidateModel>();
        if (!startup.NoScanYet)
        {
            foreach (var r in startup.Rows)
            {
                var pickable = startup.AuthoritativeDecisions ? r.Decision?.IsManuallyEligible == true : r.Eligibility == StartupEligibility.EligibleRunEntry;
                if (!pickable) continue;
                var scope = StartupTargetToken.ScopeOf(r.Source);
                var selection = startup.AuthoritativeDecisions ? r.Selection
                    : r.CatalogEntryId is null && startup.TemplateEntryId is not null && scope is { } sc
                        ? new StartupSelection(startup.TemplateEntryId, StartupTargetToken.For(sc, r.Name)) : null;
                var entryId = r.CatalogEntryId;
                if ((entryId is null && selection is null) || IsProtected(entryId, selection?.Token)) continue;
                var scopeText = Strings.Get("StartupSource_" + r.Source);
                var initialChecked = previousChecked.TryGetValue(Identity(entryId, selection), out var wasChecked) ? wasChecked : r.Recommended;
                var reason = !string.IsNullOrWhiteSpace(r.EvidenceFinding?.Explanation)
                    ? Fmt.EngineDetail(r.EvidenceFinding!.Explanation)
                    : !string.IsNullOrWhiteSpace(r.Decision?.ManualReason)
                        ? Fmt.ManualReason(r.Decision!)
                        : Strings.Get("ItemStartupBody");
                var statusTag = Strings.Get(r.Recommended ? "HomeStartupRecommendedTag" : "HomeStartupManualTag");
                candidates.Add(new HomeStartupCandidateModel(r.Name, Fmt.Name(r.Name), scopeText, reason, Strings.Get("HomeStartupTradeOff"), r.Recommended, statusTag,
                    entryId, selection, initialChecked, OnUserSelection));
            }
        }
        StartupCandidates = candidates;
        Raise(nameof(HasAnyChange));
    }

    /// <summary>
    /// Brings changes onto Home from elsewhere. A listed item is ticked only when the handoff is the user's own choice and the change can be
    /// undone; anything else (an imported file, a change that cannot be fully undone) is listed for the user to tick.
    /// </summary>
    private void Add(ReviewHandoff handoff)
    {
        var options = Services.Data.LoadReview().Options.Where(o => !IsProtected(o.EntryId)).ToDictionary(o => o.EntryId, StringComparer.Ordinal);
        var picked = Picked.ToList();
        var skipped = 0;
        var added = false;
        foreach (var id in handoff.EntryIds)
        {
            var existing = AllChanges.Concat(picked).FirstOrDefault(c => c.CatalogEntryId == id);
            options.TryGetValue(id, out var o);
            var tick = handoff.PreTick && o is not null && o.Reversibility == ReversibilityClass.Reversible;
            if (existing is not null) { if (tick) existing.IsChecked = true; continue; }
            if (o is null) { skipped++; continue; }
            picked.Add(new HomeStartupCandidateModel(o.Title, o.Title, "", o.Body, Present.Reversibility(o.Reversibility).Text, false,
                Present.Reversibility(o.Reversibility).Text, o.EntryId, null, tick, OnUserSelection));
            added = true;
        }
        foreach (var pick in handoff.Startup)
        {
            if (IsProtected(pick.Selection.EntryId, pick.Selection.Token)) { skipped++; continue; }
            var existing = AllChanges.Concat(picked).FirstOrDefault(c => c.Selection?.Token == pick.Selection.Token);
            if (existing is not null) { existing.IsChecked = true; continue; }
            var game = pick.Selection.GamePath is not null;
            picked.Add(new HomeStartupCandidateModel(pick.Title, game ? Fmt.Name(pick.Title) : Fmt.S("ItemStartupTitle", Fmt.Name(pick.Title)), "", Strings.Get(game ? "ItemGameBody" : "ItemStartupBody"), Strings.Get(game ? "HomeGameTradeOff" : "HomeStartupTradeOff"), false,
                Strings.Get(game ? "HomeGameManualTag" : "HomeStartupManualTag"), null, pick.Selection, true, OnUserSelection));
            added = true;
        }
        if (added) Picked = picked;
        if (skipped > 0) Banner = BannerView.Note(Fmt.S("ReviewSkippedFormat", skipped));
        Optimizer.Discard();
        Raise(nameof(HasAnyChange));
        BuildJourney();
    }

    private bool IsProtected(string? entryId, string? token = null) => Services.Settings.Optimization.IsProtected(entryId, token);
    private bool IsProtected(HomeStartupCandidateModel c) => IsProtected(c.CatalogEntryId, c.Selection?.Token);

    // Exact identities: the catalog entry id, and the discovered registration's token.
    private static IEnumerable<string> KeysOf(HomeStartupCandidateModel c)
    {
        if (c.CatalogEntryId is { } id) yield return id;
        if (c.Selection is { } s) yield return "startup:" + s.Token;
    }

    private HashSet<string> SelectionKeys() => AllChanges.Where(c => c.IsChecked && c.CanPick && !IsProtected(c)).SelectMany(KeysOf).ToHashSet(StringComparer.Ordinal);

    private void RefreshActivity(ResultsModel? read = null)
    {
        var results = read ?? Services.Data.LoadResults();
        var pending = results.Pending?.Count ?? 0;
        var completed = results.Experiments?.Count(e => e.Outcome.Performance != ExperimentPerformanceStatus.Pending)
            ?? results.Rows.Count;
        PendingResultsCount = pending;
        CompletedOutcomesCount = completed;
        OptimizationStatusSummary = pending > 0
            ? Fmt.S("HomePendingSummaryFormat", pending)
            : completed > 0 ? Fmt.S("HomeResultsSummaryFormat", completed) : "";
    }

    private void RaiseSelection()
    {
        Raise(nameof(SelectedCount));
        Raise(nameof(SelectedText));
        OptimizeSelectedCommand.Changed();
        Raise(nameof(ShowChoices));
        BuildJourney();
    }

    /// <summary>A change that was made is spent: it leaves the selection so a retry cannot send it again. Everything else stays ticked.</summary>
    private void OnApplied(IReadOnlySet<string> made)
    {
        _clearing = true;
        foreach (var c in StartupCandidates.Where(c => KeysOf(c).Any(made.Contains))) c.IsChecked = false;
        if (Picked.Any(c => KeysOf(c).Any(made.Contains))) Picked = [.. Picked.Where(c => !KeysOf(c).Any(made.Contains))];
        _clearing = false;
        RefreshActivity();
    }

    private void OnUserSelection()
    {
        if (!_clearing) Optimizer.Discard();
        RaiseSelection();
    }

    /// <summary>
    /// The one Optimize action: preflight exactly the ticked changes, then go to the engine's protected confirmation. It stops on this page
    /// when something needs the user (a warning, a change that cannot be fully undone, a refusal, or a preview-only engine). The selection
    /// stays as it is whatever happens, except after every change was made.
    /// </summary>
    public async Task OptimizeSelectedAsync()
    {
        var chosen = AllChanges.Where(c => c.IsChecked && c.CanPick && !IsProtected(c)).ToList();
        if (chosen.Count == 0 || DiagnosisOnly || Optimizer.Busy) return;
        var keys = SelectionKeys();
        var entries = chosen.Where(c => c.CatalogEntryId is not null).Select(c => c.CatalogEntryId!).Distinct(StringComparer.Ordinal).ToList();
        var startup = chosen.Where(c => c.Selection is not null).Select(c => new StartupPick(c.PlainName, c.Selection!)).ToList();
        Services.PendingReview = new ReviewHandoff(entries, startup);
        Optimizer.Refresh();
        Optimizer.Select(keys);
        await Optimizer.PlanAsync();
        if (keys.SetEquals(SelectionKeys())) await Optimizer.ApplyIfNothingToAskAsync(keys);
    }

    public Task ScanAsync() => ScanAsync(Diagnostics.ScanMode.Quick);

    public async Task ScanAsync(Diagnostics.ScanMode mode)
    {
        if (IsScanning) return;
        using var cts = _cts = new CancellationTokenSource();
        IsScanning = true;
        _attempt = null;
        _incompleteStages = [];
        Banner = null;
        State = ScanState.Scanning;
        Stages = [.. Services.Data.ScanStages(mode).Select(id => Stage(id, null, running: false))];
        ScanStatus = Strings.Get(Services.Data.Source == DataSource.Fixture ? "ScanRunningSimulated" : "ScanRunning");
        var started = System.Diagnostics.Stopwatch.StartNew();
        void ShowElapsed() => ElapsedText = Fmt.S("ScanElapsedFormat", (int)started.Elapsed.TotalSeconds);
        ShowElapsed();
        // Runs only while a scan does.
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        timer.Tick += (_, _) => ShowElapsed();
        timer.Start();
        BuildJourney();
        RaiseScan();
        try
        {
            // A report queued by a scan that has ended is dropped.
            var outcome = await Services.Data.ScanAsync(mode, new Progress<string>(report => { if (ReferenceEquals(_cts, cts)) OnStage(report); }), cts.Token);
            if (_disposed) return;
            LastScanMode = outcome.Mode;
            DeferredStages = outcome.DeferredStages ?? [];
            LastScanHitDeadline = outcome.BoundedReport?.HitDeadline == true;
            Raise(nameof(LastScanMode));
            Raise(nameof(DeferredStages));
            Raise(nameof(LastScanHitDeadline));
            var done = outcome.BoundedReport?.Stages.ToDictionary(x => x.StageId, x => x.Status) ?? [];
            // The sample-data scan has no report; a real stage missing from one did not run.
            var unreported = outcome.BoundedReport is null ? ScanStageStatus.Completed : ScanStageStatus.Canceled;
            Stages = [.. Stages.Select(r => Stage(r.Id, done.TryGetValue(r.Id, out var status) ? status : unreported, running: false))];
            _incompleteStages = [.. Stages.Where(r => r.Status is ScanStageStatus.TimedOut or ScanStageStatus.Denied or ScanStageStatus.Failed or ScanStageStatus.Partial).Select(r => r.Id)];
            IsScanning = false;
            ScanStatus = "";
            // The scan panel states the outcome; a second summary above it could only disagree.
            await ReloadAsync();
        }
        catch (OperationCanceledException)
        {
            await StoppedAsync(ScanState.Cancelled);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
        {
            await StoppedAsync(ScanState.Failed);
        }
        finally
        {
            timer.Stop();
            IsScanning = false;
            _cts = null;
            BuildJourney();
            RaiseScan();
        }
    }

    // Whatever was measured before the stop is stored and shown; the stages say what was not.
    private Task StoppedAsync(ScanState state)
    {
        if (_disposed) return Task.CompletedTask;
        _attempt = state;
        IsScanning = false;
        ScanStatus = "";
        Stages = [.. Stages.Select(r => r.Status is null ? Stage(r.Id, ScanStageStatus.Canceled, running: false) : r)];
        return ReloadAsync();
    }

    private void OnStage(string report)
    {
        if (report.Split('|') is not ["stage", var id, var value]) return;
        var status = Enum.TryParse<ScanStageStatus>(value, out var parsed) ? parsed : (ScanStageStatus?)null;
        Stages = [.. Stages.Select(r => r.Id == id ? Stage(id, status, running: status is null) : r)];
        if (status is null && Stages.FirstOrDefault(r => r.Id == id) is { } row) { ScanStatus = row.Label; Raise(nameof(ScanBody)); }
    }

    private static ScanStageRow Stage(string id, ScanStageStatus? status, bool running)
    {
        var (key, symbol) = status switch
        {
            null when running => ("Running", SymbolRegular.ArrowSync24),
            null => ("Pending", SymbolRegular.Circle24),
            ScanStageStatus.Completed or ScanStageStatus.Cached => ("Completed", SymbolRegular.CheckmarkCircle24),
            ScanStageStatus.Canceled => ("Canceled", SymbolRegular.SubtractCircle24),
            ScanStageStatus.Partial or ScanStageStatus.TimedOut => (status.ToString()!, SymbolRegular.Warning24),
            _ => (status.ToString()!, SymbolRegular.DismissCircle24),
        };
        return new ScanStageRow(id, Strings.Get("ScanStage_" + Fmt.Key(id)), Strings.Get("ScanStageState_" + key), symbol, status);
    }

    public override void Dispose()
    {
        _disposed = true;
        _cts?.Cancel();
        Optimizer.Dispose();
        base.Dispose();
    }
}
