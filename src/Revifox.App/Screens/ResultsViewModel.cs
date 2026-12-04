using System.Globalization;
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
    private bool _includeScore = true, _includeMetrics = true, _includeComparisons = true;
    private readonly HashSet<string> _selectedNames = new(StringComparer.Ordinal);
    private IReadOnlyList<NameChoice> _nameChoices = [];
    private IReadOnlyList<string> _suspects = [];
    private ReportInput? _input;
    private string _reportStatus = "";

    public ResultsViewModel(AppServices s) : base(s)
    {
        UndoBatchCommand = new RelayCommand(_ => Services.Navigate("changes"));
    }

    public override string Key => "results";
    public override string GroupKey => "NavGroupFix";
    public override string Title => Strings.Get("NavResults");
    public override SymbolRegular Symbol => SymbolRegular.ArrowTrendingLines24;

    public RelayCommand UndoBatchCommand { get; }
    public Func<string, bool>? CopyText { get; set; }
    public Func<string, bool>? SaveText { get; set; }

    public IReadOnlyList<PendingResultModel> Pending { get; private set; } = [];
    public bool HasPending => Pending.Count > 0;
    public AttributionView Attribution { get; private set; } = AttributionPresenter.Build(new AttributionModel([], NoData: true));
    public IReadOnlyList<ComparisonView> Regressions { get => _regressions; private set => Set(ref _regressions, value); }
    public IReadOnlyList<ComparisonView> Others { get => _others; private set => Set(ref _others, value); }
    public bool NothingApplied { get => _nothingApplied; private set => Set(ref _nothingApplied, value); }
    public bool HasRegression => Regressions.Count > 0;
    public IReadOnlyList<string> SuspectNames { get => _suspects; private set { if (Set(ref _suspects, value)) Raise(nameof(HasSuspects)); } }
    public bool HasSuspects => SuspectNames.Count > 0;
    public string ReportText { get => _reportText; private set => Set(ref _reportText, value); }
    public string ReportStatus { get => _reportStatus; private set => Set(ref _reportStatus, value); }

    public bool IncludeScore { get => _includeScore; set { if (Set(ref _includeScore, value)) Rebuild(); } }
    public bool IncludeMetrics { get => _includeMetrics; set { if (Set(ref _includeMetrics, value)) Rebuild(); } }
    public bool IncludeComparisons { get => _includeComparisons; set { if (Set(ref _includeComparisons, value)) Rebuild(); } }
    public IReadOnlyList<NameChoice> NameChoices { get => _nameChoices; private set => Set(ref _nameChoices, value); }

    public override void Refresh()
    {
        var results = Services.Data.LoadResults();
        var rows = results.Rows;
        Regressions = [.. rows.Where(r => r.Result.IsRegression).Select(r => ComparisonPresenter.View(r, IsAdvanced))];
        Others = [.. rows.Where(r => !r.Result.IsRegression).Select(r => ComparisonPresenter.View(r, IsAdvanced))];
        Pending = [.. (results.Pending ?? []).Select(p => new PendingResultModel(Fmt.Name(p.Title), Fmt.S("PendingProgressFormat", p.BootsSeen, p.BootsNeeded),
            p.BootsNeeded > 0 ? Math.Clamp(100.0 * p.BootsSeen / p.BootsNeeded, 0, 100) : 0, Fmt.S("PendingSinceFormat", p.AppliedAtUtc.ToLocalTime().ToString("d", CultureInfo.CurrentCulture))))];
        Attribution = AttributionPresenter.Build(Services.Data.LoadAttribution());
        NothingApplied = results.NothingAppliedYet && rows.Count == 0 && Pending.Count == 0;
        Raise(nameof(HasRegression)); Raise(nameof(Pending)); Raise(nameof(HasPending)); Raise(nameof(Attribution));
        var home = Services.Data.LoadHome();
        SuspectNames = [.. Services.Data.LoadTimeline().ViewModel.Entries
            .Where(e => e.Kind == TimelineEntryKind.StepChange && e.Cause == CauseLabel.Suspected && e.Attribution is { Candidates.Count: > 0 })
            .SelectMany(e => e.Attribution!.Candidates.Select(c => c.Title)).Distinct(StringComparer.Ordinal)];
        _selectedNames.IntersectWith(SuspectNames);
        NameChoices = [.. SuspectNames.Select(n => new NameChoice(n, _selectedNames.Contains(n), OnNameToggled))];
        _input = new ReportInput(home.Score?.Result, home.LastScanUtc, home.Metrics, rows, SuspectNames, Illustrative: Services.Data.Source == DataSource.Fixture);
        Rebuild();
    }

    private void Rebuild()
    {
        if (_input is null) return;
        ReportText = ShareReport.Build(_input, new ReportOptions(IncludeScore, IncludeMetrics, IncludeComparisons, _selectedNames));
    }

    private void OnNameToggled(string name, bool selected)
    {
        if (selected) _selectedNames.Add(name); else _selectedNames.Remove(name);
        Rebuild();
    }

    public void Copy() => ReportStatus = Strings.Get(CopyText?.Invoke(ReportText) == true ? "ReportCopied" : "ReportCopyFailed");

    public void Save() => ReportStatus = Strings.Get(SaveText?.Invoke(ReportText) == true ? "ReportSaved" : "ReportNotSaved");
}

public sealed record PendingResultModel(string Title, string Progress, double Percent, string Since)
{
    public string AutomationName => $"{Title}. {Progress}. {Since}";
}

public sealed class NameChoice(string name, bool selected, Action<string, bool> changed) : Observable
{
    private bool _selected = selected;
    public string Name { get; } = name;
    public bool IsSelected { get => _selected; set { if (Set(ref _selected, value)) changed(Name, value); } }
}
