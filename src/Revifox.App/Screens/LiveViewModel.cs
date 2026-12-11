using System.Globalization;
using System.IO;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed record LiveStatementModel(string Text, ChipSpec Evidence, ChipSpec Label, ChipSpec Severity);

public sealed class LiveViewModel : ScreenViewModel
{
    private CancellationTokenSource? _cts;
    private CancellationTokenSource? _monitorCts;
    private string _monitorStatus = "";
    private bool _running, _hasResult;
    private string _status = "", _footer = "";
    private IReadOnlyList<LiveStatementModel> _statements = [];
    private IReadOnlyList<GapView> _notMeasured = [];

    public LiveViewModel(AppServices s) : base(s)
    {
        StartCommand = new RelayCommand(_ => _ = RunAsync(), _ => !Running);
        CancelCommand = new RelayCommand(_ => _cts?.Cancel(), _ => Running);
        StartMonitorCommand = new RelayCommand(_ => _ = RunMonitorAsync(), _ => CanMonitor && _monitorCts is null);
        StopMonitorCommand = new RelayCommand(_ => _monitorCts?.Cancel(), _ => _monitorCts is not null);
    }

    public override string Key => "live";
    public override string Title => Strings.Get("NavLive");
    public override SymbolRegular Symbol => SymbolRegular.Pulse24;

    public RelayCommand StartCommand { get; }
    public RelayCommand CancelCommand { get; }
    public RelayCommand StartMonitorCommand { get; }
    public RelayCommand StopMonitorCommand { get; }
    public bool CanMonitor => Services.Data is LiveAppData;
    public string MonitorStatus { get => _monitorStatus; private set => Set(ref _monitorStatus, value); }
    public bool Running { get => _running; private set { if (Set(ref _running, value)) { StartCommand.Changed(); CancelCommand.Changed(); } } }
    public bool HasResult { get => _hasResult; private set => Set(ref _hasResult, value); }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public string Footer { get => _footer; private set => Set(ref _footer, value); }
    public IReadOnlyList<LiveStatementModel> Statements { get => _statements; private set => Set(ref _statements, value); }
    public IReadOnlyList<GapView> NotMeasured { get => _notMeasured; private set { if (Set(ref _notMeasured, value)) Raise(nameof(HasNotMeasured)); } }
    public bool HasNotMeasured => NotMeasured.Count > 0;

    private async Task RunMonitorAsync()
    {
        if (Services.Data is not LiveAppData live || _monitorCts is not null) return;
        using var cts = _monitorCts = new CancellationTokenSource();
        StartMonitorCommand.Changed();
        StopMonitorCommand.Changed();
        MonitorStatus = Strings.Get("MonitorWaiting");
        try
        {
            await live.RunSessionMonitorAsync(new Progress<double?>(cpu =>
            {
                if (_monitorCts != cts || cts.IsCancellationRequested) return;
                MonitorStatus = cpu is { } value ? Fmt.S("MonitorCpu", Fmt.Num(value)) : Strings.Get("MonitorUnavailable");
            }), cts.Token);
        }
        catch (OperationCanceledException) { MonitorStatus = ""; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            MonitorStatus = Strings.Get("MonitorUnavailable");
        }
        finally
        {
            _monitorCts = null;
            StartMonitorCommand.Changed();
            StopMonitorCommand.Changed();
        }
    }

    public override void Dispose()
    {
        _cts?.Cancel();
        _monitorCts?.Cancel();
        base.Dispose();
    }

    public async Task RunAsync()
    {
        if (Running) return;
        using var cts = _cts = new CancellationTokenSource();
        Running = true;
        Status = Strings.Get(Services.Data.Source == DataSource.Fixture ? "LiveRunningSimulated" : "LiveRunning");
        try
        {
            var m = await Services.Data.RunLiveAsync(cts.Token);
            Statements = [.. m.Explanation.Statements.Select(s => new LiveStatementModel(LivePresenter.Sentence(s), Present.Evidence(s.Basis), LivePresenter.LabelChip(s.Label), Present.Severity(s.Severity)))];
            NotMeasured = [.. m.Explanation.NotMeasured.Select(k => new GapView(Strings.Get("LiveGapName_" + Fmt.Key(k)), LivePresenter.NotMeasured(k)))];
            Footer = Fmt.S(m.Simulated ? "LiveFooterSimulated" : "LiveFooter", Fmt.Num(m.Duration.TotalSeconds), m.At.ToLocalTime().ToString("t", CultureInfo.CurrentCulture));
            HasResult = true;
            Status = "";
        }
        catch (OperationCanceledException)
        {
            Status = Strings.Get("LiveCancelled");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Status = Strings.Get("LiveFailed");
        }
        finally
        {
            Running = false;
            _cts = null;
        }
    }
}
