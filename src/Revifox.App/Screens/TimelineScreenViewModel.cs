using Revifox.App.Design;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.App.Timeline;
using Revifox.Core;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed class TimelineViewModelScreen : ScreenViewModel
{
    private TimelineScreen? _screen;
    private IReadOnlyList<TimelineRowView> _rows = [];
    private BannerView? _banner;
    private string? _message;
    private bool _showChart;
    private string _summary = "";
    private int _visible = PageSize;

    public TimelineViewModelScreen(AppServices s) : base(s)
    {
        ShowMoreCommand = new RelayCommand(_ => { _visible += PageSize; BuildRows(); }, _ => CanShowMore);
    }

    public override string Key => "timeline";
    public override string Title => Strings.Get("NavTimeline");
    public override SymbolRegular Symbol => SymbolRegular.ClockToolbox24;

    public IReadOnlyList<BootPoint> Points => _screen?.ViewModel.Points ?? [];
    public double? Median => _screen?.ViewModel.MedianSeconds;
    public bool MedianPreliminary => _screen?.ViewModel.MedianIsPreliminary ?? false;
    public bool ShowChart { get => _showChart; private set => Set(ref _showChart, value); }
    public string? Message { get => _message; private set { if (Set(ref _message, value)) Raise(nameof(HasMessage)); } }
    public bool HasMessage => Message is not null;
    public string Summary { get => _summary; private set => Set(ref _summary, value); }
    public BannerView? Banner { get => _banner; private set => Set(ref _banner, value); }
    public IReadOnlyList<TimelineRowView> Rows { get => _rows; private set => Set(ref _rows, value); }
    public string Footnote => Strings.Get("EventsFootnote");

    public const int PageSize = 50;

    public RelayCommand ShowMoreCommand { get; }
    public bool CanShowMore => ShowChart && TotalEntries > _visible;
    public string ShownText => ShowChart && TotalEntries > PageSize ? Fmt.S("TimelineShownFormat", Math.Min(_visible, TotalEntries), TotalEntries) : "";
    public bool HasShownText => ShownText.Length > 0;
    private int TotalEntries => _screen?.ViewModel.Entries.Count ?? 0;

    public override void Refresh()
    {
        _screen = Services.Data.LoadTimeline();
        Message = _screen.Message;
        ShowChart = _screen.ShowChart;
        Summary = _screen.ChartSummary ?? "";
        Banner = _screen.LastRunBanner is { } b ? BannerView.Heads(b) : null;
        BuildRows();
        Raise(nameof(Points)); Raise(nameof(Median)); Raise(nameof(MedianPreliminary));
    }

    private void BuildRows()
    {
        Rows = [.. _screen!.ViewModel.Entries.Take(_visible).Select(e =>
        {
            var row = TimelineScreen.RowFor(e);
            var cause = e.Kind == TimelineEntryKind.StepChange ? Present.Cause(e.Cause ?? CauseLabel.Unknown) : null;
            var isName = e.Kind == TimelineEntryKind.Event;
            return new TimelineRowView(row.When, row.Kind, isName ? Fmt.Name(row.Title) : row.Title, cause, row.Cause, TitleIsName: isName);
        })];
        Raise(nameof(CanShowMore)); Raise(nameof(ShownText)); Raise(nameof(HasShownText));
        ShowMoreCommand.Changed();
    }
}
