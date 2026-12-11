using System.Globalization;
using System.Windows;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Core;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed class ResultsViewModel : ScreenViewModel
{
    private IReadOnlyList<ComparisonView> _regressions = [], _others = [];
    private bool _nothingApplied;
    private string _reportText = "";
    private bool _includeMetrics = true, _includeComparisons = true;
    private readonly HashSet<string> _selectedNames = new(StringComparer.Ordinal);
    private IReadOnlyList<NameChoice> _nameChoices = [];
    private IReadOnlyList<string> _suspects = [];
    private ReportInput? _input;
    private string _reportStatus = "";

    public ResultsViewModel(AppServices s) : base(s)
    {
        // Sample data never touches the real clipboard or disk; the view only fills these in when they are still empty.
        if (s.Data.Source == DataSource.Fixture) CopyText = SaveText = _ => true;
        OpenHistoryCommand = new RelayCommand(_ => Services.Navigate("changes"));
        BenchmarksCommand = new RelayCommand(_ => Services.Navigate("benchmarks"));
    }

    public override string Key => "results";
    public override string Title => Strings.Get("NavResults");
    public override SymbolRegular Symbol => SymbolRegular.ArrowTrendingLines24;

    public RelayCommand OpenHistoryCommand { get; }
    public RelayCommand BenchmarksCommand { get; }
    public IReadOnlyList<string> BenchmarkHistory { get; private set; } = [];
    public bool HasBenchmarkHistory => BenchmarkHistory.Count > 0;
    public IReadOnlyList<string> PostUndoBenchmarks { get; private set; } = [];
    public bool HasPostUndoBenchmarks => PostUndoBenchmarks.Count > 0;
    public Func<string, bool>? CopyText { get; set; }
    public Func<string, bool>? SaveText { get; set; }

    public IReadOnlyList<PendingResultModel> Pending { get; private set; } = [];
    public bool HasPending => Pending.Count > 0;
    public IReadOnlyList<ExperimentOutcomeView> Outcomes { get; private set; } = [];
    public bool HasOutcomes => Outcomes.Count > 0;
    public AttributionView Attribution { get; private set; } = AttributionPresenter.Build(new AttributionModel([], NoData: true));
    public IReadOnlyList<ComparisonView> Regressions { get => _regressions; private set => Set(ref _regressions, value); }
    public IReadOnlyList<ComparisonView> Others { get => _others; private set => Set(ref _others, value); }
    public bool NothingApplied { get => _nothingApplied; private set => Set(ref _nothingApplied, value); }
    public bool HasRegression => Regressions.Count > 0;
    public IReadOnlyList<string> SuspectNames { get => _suspects; private set { if (Set(ref _suspects, value)) Raise(nameof(HasSuspects)); } }
    public bool HasSuspects => SuspectNames.Count > 0;
    public string ReportText { get => _reportText; private set => Set(ref _reportText, value); }
    public string ReportStatus { get => _reportStatus; private set => Set(ref _reportStatus, value); }

    public bool IncludeMetrics { get => _includeMetrics; set { if (Set(ref _includeMetrics, value)) Rebuild(); } }
    public bool IncludeComparisons { get => _includeComparisons; set { if (Set(ref _includeComparisons, value)) Rebuild(); } }
    public IReadOnlyList<NameChoice> NameChoices { get => _nameChoices; private set => Set(ref _nameChoices, value); }

    public override void Refresh()
    {
        RefreshBenchmarks();
        var results = Services.Data.LoadResults();
        var rows = results.Rows;
        Regressions = [.. rows.Where(r => r.Result.IsRegression).Select(r => ComparisonPresenter.View(r, IsAdvanced))];
        Others = [.. rows.Where(r => !r.Result.IsRegression).Select(r => ComparisonPresenter.View(r, IsAdvanced))];
        Pending = [.. (results.Pending ?? []).Select(p => new PendingResultModel(Fmt.Name(p.Title), Fmt.S("PendingProgressFormat", p.BootsSeen, p.BootsNeeded),
            p.BootsNeeded > 0 ? Math.Clamp(100.0 * p.BootsSeen / p.BootsNeeded, 0, 100) : 0, Fmt.S("PendingSinceFormat", p.AppliedAtUtc.ToLocalTime().ToString("d", CultureInfo.CurrentCulture))))];
        Outcomes = [.. (results.Experiments ?? []).Select(ToOutcomeView)];
        Attribution = AttributionPresenter.Build(Services.Data.LoadAttribution());
        NothingApplied = results.NothingAppliedYet && rows.Count == 0 && Pending.Count == 0 && Outcomes.Count == 0;
        Raise(nameof(HasRegression)); Raise(nameof(Pending)); Raise(nameof(HasPending)); Raise(nameof(Outcomes)); Raise(nameof(HasOutcomes)); Raise(nameof(Attribution));
        var home = Services.Data.LoadHome();
        SuspectNames = [.. Services.Data.LoadTimeline().ViewModel.Entries
            .Where(e => e.Kind == TimelineEntryKind.StepChange && e.Cause == CauseLabel.Suspected && e.Attribution is { Candidates.Count: > 0 })
            .SelectMany(e => e.Attribution!.Candidates.Select(c => c.Title)).Distinct(StringComparer.Ordinal)];
        _selectedNames.IntersectWith(SuspectNames);
        NameChoices = [.. SuspectNames.Select(n => new NameChoice(n, _selectedNames.Contains(n), OnNameToggled))];
        _input = new ReportInput(home.LastScanUtc, home.Metrics, rows, SuspectNames, Illustrative: Services.Data.Source == DataSource.Fixture);
        Rebuild();
    }

    private void RefreshBenchmarks()
    {
        if (Services.Data is not LiveAppData live) return;
        var history = live.LoadBenchmarkHistory();
        BenchmarkHistory = history.Take(20).Select(r =>
        {
            var domain = Strings.Get("BenchmarkDomain_" + r.Domain);
            var value = r.Domain == BenchmarkDomain.Responsiveness ? r.P95Value : r.MedianValue;
            var outcome = r.Status == BenchmarkRunStatus.Completed
                ? Fmt.S("ValueUnitFormat", Fmt.Num(value), r.Unit)
                : Strings.Get("BenchmarkStatus_" + r.Status);
            return Fmt.S("BenchmarkHistoryLine", r.ObservedAtUtc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture), domain, outcome);
        }).ToArray();
        PostUndoBenchmarks = live.LoadPostUndoBenchmarks(history).Select(r => Fmt.S("BenchmarkUndoLine",
            Fmt.Name(r.Change.Title), Strings.Get("BenchmarkDomain_" + r.Domain),
            Strings.Get("OutcomePerformance_" + r.Outcome.Performance), r.Outcome.ValidBeforeCount, r.Outcome.ValidAfterCount)).ToArray();
        Raise(nameof(BenchmarkHistory));
        Raise(nameof(PostUndoBenchmarks));
        Raise(nameof(HasBenchmarkHistory));
        Raise(nameof(HasPostUndoBenchmarks));
    }

    private void Rebuild()
    {
        if (_input is null) return;
        ReportText = ShareReport.Build(_input, new ReportOptions(IncludeMetrics, IncludeComparisons, _selectedNames));
    }

    private void OnNameToggled(string name, bool selected)
    {
        if (selected) _selectedNames.Add(name); else _selectedNames.Remove(name);
        Rebuild();
    }

    public void Copy() => ReportStatus = Strings.Get(CopyText?.Invoke(ReportText) == true ? "ReportCopied" : "ReportCopyFailed");

    public void Save() => ReportStatus = Strings.Get(SaveText?.Invoke(ReportText) == true ? "ReportSaved" : "ReportNotSaved");

    private static ExperimentOutcomeView ToOutcomeView(BootExperimentReport report)
    {
        var o = report.Outcome;
        var stateText = $"{Strings.Get("OutcomeStatePrefix")}: {Strings.Get("OutcomeState_" + o.State)}";
        var stabilityText = $"{Strings.Get("OutcomeStabilityPrefix")}: {Strings.Get("OutcomeStability_" + o.Stability)}";
        var performanceText = $"{Strings.Get("OutcomePerformancePrefix")}: {Strings.Get("OutcomePerformance_" + o.Performance)}";
        var samplesText = Fmt.S("OutcomeSamplesFormat", o.ValidBeforeCount, o.ValidAfterCount, o.ExcludedCount);
        var deltaText = o.Delta is { } d
            ? Fmt.S(d < 0 ? "DeltaLowerFormat" : d > 0 ? "DeltaHigherFormat" : "DeltaNone",
                Fmt.S("ValueUnitFormat", Fmt.Num(Math.Abs(d) / 1000.0, "0.#"), Strings.Get("UnitSeconds")))
            : Strings.Get("DeltaUnknown");
        var attributionText = o.AttributionVerified
            ? Strings.Get("OutcomeAttributionVerified")
            : report.SharedBatchWindow
                ? Strings.Get("OutcomeAttributionBatchOnly")
                : Strings.Get("OutcomeAttributionUnverified");
        var adverseText = o.AdverseSignals.Count > 0 ? string.Join(", ", o.AdverseSignals) : null;
        return new ExperimentOutcomeView(
            Fmt.Name(report.Change.Title),
            report.Change.EntryId,
            stateText,
            stabilityText,
            performanceText,
            samplesText,
            deltaText,
            attributionText,
            report.SummaryReason,
            adverseText,
            o.Performance == ExperimentPerformanceStatus.Pending,
            o.Performance == ExperimentPerformanceStatus.Regressed,
            report.BootsRemaining,
            report.Experiment,
            o);
    }
}

public sealed record ExperimentOutcomeView(
    string Title,
    string EntryId,
    string StateText,
    string StabilityText,
    string PerformanceText,
    string SamplesText,
    string DeltaText,
    string AttributionText,
    string? SummaryReason,
    string? AdverseSignalsText,
    bool IsPending,
    bool IsRegression,
    int BootsRemaining,
    ExperimentV1 Experiment,
    OutcomeV1 Outcome)
{
    public bool HasSummaryReason => !string.IsNullOrWhiteSpace(SummaryReason);
    public bool HasAdverseSignals => !string.IsNullOrWhiteSpace(AdverseSignalsText);
    public string AutomationName => $"{Title}. {StateText}. {StabilityText}. {PerformanceText}. {SamplesText}.";
}

public sealed record PendingResultModel(string Title, string Progress, double Percent, string Since)
{
    public override string ToString() => AutomationName;
    public string AutomationName => $"{Title}. {Progress}. {Since}";
}

public sealed class NameChoice(string name, bool selected, Action<string, bool> changed) : Observable
{
    public override string ToString() => Name;
    private bool _selected = selected;
    public string Name { get; } = name;
    public bool IsSelected { get => _selected; set { if (Set(ref _selected, value)) changed(Name, value); } }
}
