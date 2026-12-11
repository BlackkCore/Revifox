using System.Windows.Input;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Core.Apps;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed record FindingCardModel(string Id, FindingView View, bool CanReview, bool IsKept, ICommand ReviewCommand, ICommand KeepCommand, string KeepLabel)
{
    public override string ToString() => View.Title;
    public string KeepName => $"{KeepLabel}: {View.Title}";
    public string ReviewName => $"{Strings.Get("ButtonReview")}: {View.Title}";
}

public sealed record FindingGroup(string Title, IReadOnlyList<FindingCardModel> Cards)
{
    public override string ToString() => Title;
}

public sealed class FindingsViewModel : ScreenViewModel
{
    private IReadOnlyList<FindingGroup> _groups = [];
    private IReadOnlyList<GapView> _gaps = [];
    private IReadOnlyList<FindingCardModel> _kept = [];
    private bool _noScanYet, _allClear;
    private string _statusMessage = "";

    public FindingsViewModel(AppServices s) : base(s) { }

    public override string Key => "findings";
    public override string Title => Strings.Get("NavFindings");
    public override SymbolRegular Symbol => SymbolRegular.SearchInfo24;

    public event Action<string>? FocusRequested;

    public IReadOnlyList<FindingGroup> Groups { get => _groups; private set => Set(ref _groups, value); }
    public IReadOnlyList<GapView> Gaps { get => _gaps; private set => Set(ref _gaps, value); }
    public IReadOnlyList<FindingCardModel> Kept { get => _kept; private set => Set(ref _kept, value); }
    public bool NoScanYet { get => _noScanYet; private set => Set(ref _noScanYet, value); }
    public bool AllClear { get => _allClear; private set => Set(ref _allClear, value); }
    public string StatusMessage { get => _statusMessage; private set => Set(ref _statusMessage, value); }
    public bool HasKept => Kept.Count > 0;
    public bool HasGaps => Gaps.Count > 0;
    public AttributionView Attribution { get; private set; } = AttributionPresenter.Build(new AttributionModel([], NoData: true));
    public IntelligentDebloatReport DebloatAdvisory { get; private set; } = new(DateTimeOffset.MinValue, []);
    public DriverDiagnosticsReport DriverAdvisory { get; private set; } = new(DateTimeOffset.MinValue, null, null, false, [], SourceStatus.NotAvailable, SourceStatus.NotAvailable, SourceStatus.NotAvailable, false, true, "");
    public bool HasDebloatAdvisory => DebloatAdvisory.Items.Count > 0;
    public bool HasDriverAdvisory => DriverAdvisory.Advisories.Count > 0;

    public override void Refresh()
    {
        Attribution = AttributionPresenter.Build(Services.Data.LoadAttribution());
        Raise(nameof(Attribution));
        DebloatAdvisory = Services.Data.LoadDebloatAdvisory();
        Raise(nameof(DebloatAdvisory));
        Raise(nameof(HasDebloatAdvisory));
        DriverAdvisory = Services.Data.LoadDriverDiagnostics();
        Raise(nameof(DriverAdvisory));
        Raise(nameof(HasDriverAdvisory));
        var m = Services.Data.LoadFindings();
        NoScanYet = m.NoScanYet;
        var visible = m.Findings.Where(f => f.Kind != FindingKind.DataGap).ToList();
        FindingCardModel Card(Finding f, bool kept) => new(f.Id, FindingPresenter.View(f, IsAdvanced), f.Actionability == FindingActionability.Actionable && !kept, kept,
            new RelayCommand(_ => Services.Navigate("home")), new RelayCommand(_ => Keep(f.Id, !kept)), Strings.Get(kept ? "ButtonShowAgain" : "ButtonKeep"));
        var groups = new List<FindingGroup>();
        void Add(string titleKey, Func<Finding, bool> pick)
        {
            var cards = visible.Where(pick).Select(f => Card(f, false)).ToList();
            if (cards.Count > 0) groups.Add(new FindingGroup(Strings.Get(titleKey), cards));
        }
        Add("GroupFixable", f => f.Actionability == FindingActionability.Actionable);
        Add("GroupAdvice", f => f.Actionability == FindingActionability.HardwareAdvice);
        Add("GroupInfo", f => f.Actionability == FindingActionability.DiagnosisOnly);
        Groups = groups;
        Gaps = [.. m.Findings.Where(f => f.Kind == FindingKind.DataGap).Select(f => { var t = FindingPresenter.For(f); return new GapView(t.Title, t.Body); })];
        Kept = [.. m.KeptAsIs.Where(f => f.Kind != FindingKind.DataGap).Select(f => Card(f, true))];
        AllClear = !m.NoScanYet && visible.Count == 0;
        Raise(nameof(HasKept));
        Raise(nameof(HasGaps));
    }

    public void Keep(string findingId, bool kept)
    {
        StatusMessage = Services.Data.SetKeptAsIs(findingId, kept)
            ? Strings.Get(kept ? "KeptAsIsDone" : "ShownAgainDone") : Strings.Get("KeptAsIsFailed");
        Refresh();
        FocusRequested?.Invoke(findingId);
    }
}
