using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows.Input;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Engine.Windows.V1;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed record ScannedAreaRow(string Title, string StatusLabel, string Summary, bool HasIssues)
{
    public override string ToString() => Title;
}

public sealed class DetectedIssueRow : Observable
{
    private bool _isSelected;
    private readonly Action _onSelectionChanged;

    public DetectedIssueRow(string actionId, string areaId, string title, string detail, string statusLabel, string categoryLabel, string reversibilityLabel, bool isNotReversible, Action onSelectionChanged)
    {
        ActionId = actionId;
        AreaId = areaId;
        Title = title;
        Detail = detail;
        StatusLabel = statusLabel;
        CategoryLabel = categoryLabel;
        ReversibilityLabel = reversibilityLabel;
        IsNotReversible = isNotReversible;
        _onSelectionChanged = onSelectionChanged;
    }

    public string ActionId { get; }
    public string AreaId { get; }
    public string Title { get; }
    public string Detail { get; }
    public string StatusLabel { get; }
    public string CategoryLabel { get; }
    public string ReversibilityLabel { get; }
    public bool IsNotReversible { get; }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (Set(ref _isSelected, value))
                _onSelectionChanged();
        }
    }

    public override string ToString() => Title;
}

public sealed record ProcessRow(string Name, int Pid, string MemoryLabel)
{
    public override string ToString() => Name;
}

public sealed record PerformanceComparisonRow(
    string Metric,
    string Before,
    string After,
    string Change,
    ComparisonOutcome Outcome)
{
    public bool IsImprovement => Outcome == ComparisonOutcome.Improved;
    public bool IsWorse => Outcome == ComparisonOutcome.Worse;
    public override string ToString() => $"{Metric}: {Before} -> {After} ({Change})";
}

/// <summary>
/// Tab 1 — Scan &amp; Boost:
/// Manual scanning via Scan My PC, polished scanning progress, per-item selectable checkboxes
/// (never auto-applying unselected items), separate cleanup categories with exact byte calculation,
/// redesigned read-only System Diagnostics, and genuine Windows + Gaming (DXGI ETW) Before &amp; After reports.
/// </summary>
public sealed class ScanBoostViewModel : ScreenViewModel
{
    private CancellationTokenSource? _cts;
    private ScanBoostSnapshot? _latestSnapshot;
    private DxgiFrameTimeCapture? _gamingCapture;
    private bool _capturingBefore;
    private PersistedWindowsSnapshot? _windowsBaseline;
    private PersistedWindowsSnapshot? _windowsAfter;
    private GamingBenchmarkSnapshot? _gamingBefore;
    private GamingBenchmarkSnapshot? _gamingAfter;
    private string _baselineStatusText = "";
    private string _comparabilityWarning = "";
    private bool _isRecordingSnapshot;

    private bool _hasScanned;
    private bool _isScanning;
    private bool _isApplying;
    private bool _isCapturingGaming;
    private int _progressPercent;
    private string _progressStage = "";
    private string _headline = "";
    private string _summaryText = "";
    private bool _showRestorePointPrompt;
    private string _restorePointPromptMessage = "";
    private bool _showBeforeAfter;
    private bool _hasRunSummary;
    private bool _diagnosticsLoaded;
    private string _beforeAfterSummary = "";
    private string _beforeAfterDiskFreed = "";
    private string _beforeAfterAppsRemoved = "";
    private string _beforeAfterServicesStartup = "";
    private string _beforeAfterOpsCounts = "";
    private string _beforeAfterSkippedCount = "0";
    private bool _showRestartBanner;
    private bool _showUltimatePerfHint;
    private string _activePowerPlan = "";
    private string _diagCpu = "";
    private string _diagRam = "";
    private string _diagProcesses = "";
    private string _diagCpuTemp = "";
    private string _diagGpuTemp = "";
    private string _diagDisk = "";
    private string _diagSsd = "";
    private string _diagBoot = "";
    private string _gamingStatusText = "";

    public ScanBoostViewModel(AppServices services) : base(services)
    {
        ScanMyPcCommand = new RelayCommand(_ => _ = StartScanAsync(), _ => !IsBusy);
        RescanCommand = new RelayCommand(_ => _ = StartScanAsync(), _ => !IsBusy);
        CancelCommand = new RelayCommand(_ => _cts?.Cancel(), _ => IsBusy);
        ApplyChangesCommand = new RelayCommand(_ => _ = BeginApplyFlowAsync(), _ => CanApplyChanges);
        SelectAllIssuesCommand = new RelayCommand(_ => SetAllIssuesSelected(true), _ => HasIssues && !IsBusy);
        ClearIssueSelectionCommand = new RelayCommand(_ => SetAllIssuesSelected(false), _ => SelectedIssueCount > 0 && !IsBusy);
        EnableAndCreateRestorePointCommand = new RelayCommand(_ => _ = ContinueApplyAsync(enableAndCreateRp: true), _ => !IsBusy);
        ContinueWithoutRestorePointCommand = new RelayCommand(_ => _ = ContinueApplyAsync(enableAndCreateRp: false), _ => !IsBusy);
        CancelRestorePointPromptCommand = new RelayCommand(_ => ShowRestorePointPrompt = false);
        OpenPowerTweaksCommand = new RelayCommand(_ => Services.Navigate("tweaks"));

        CaptureGamingBeforeCommand = new RelayCommand(_ => StartGamingCapture(isBefore: true), _ => !IsCapturingGaming);
        CaptureGamingAfterCommand = new RelayCommand(_ => StartGamingCapture(isBefore: false), _ => !IsCapturingGaming);
        StopGamingCaptureCommand = new RelayCommand(_ => _ = StopGamingCaptureAsync(), _ => IsCapturingGaming);

        SaveWindowsBaselineCommand = new RelayCommand(_ => _ = RecordWindowsSnapshotAsync(isBaseline: true), _ => !IsBusy && !IsRecordingSnapshot);
        RecordWindowsAfterCommand = new RelayCommand(_ => _ = RecordWindowsSnapshotAsync(isBaseline: false), _ => !IsBusy && !IsRecordingSnapshot && HasWindowsBaseline);
        ClearWindowsBaselineCommand = new RelayCommand(_ => ClearWindowsBaseline(), _ => !IsBusy && !IsRecordingSnapshot && HasWindowsBaseline);

        Headline = Strings.Get("ScanIdleHeadline");
        SummaryText = Strings.Get("ScanIdleSubtitle");
        LoadPersistedSnapshots();
        LoadInitialDiagnosticsOnly();
    }

    public override string Key => "scan";
    public override string Title => Strings.Get("NavScanBoost");
    public override SymbolRegular Symbol => SymbolRegular.Flash24;

    public ObservableCollection<DetectedIssueRow> Issues { get; } = [];
    public ObservableCollection<ScannedAreaRow> ScannedAreas { get; } = [];
    public ObservableCollection<ProcessRow> HeavyProcesses { get; } = [];
    public ObservableCollection<PerformanceComparisonRow> WindowsPerformanceRows { get; } = [];
    public ObservableCollection<PerformanceComparisonRow> StorageRecoveryRows { get; } = [];
    public ObservableCollection<PerformanceComparisonRow> GamingPerformanceRows { get; } = [];
    public ObservableCollection<string> CompletedOps { get; } = [];
    public ObservableCollection<string> FailedOps { get; } = [];
    public ObservableCollection<string> SkippedOps { get; } = [];

    public ICommand ScanMyPcCommand { get; }
    public ICommand RescanCommand { get; }
    public ICommand CancelCommand { get; }
    public ICommand ApplyChangesCommand { get; }
    public ICommand SelectAllIssuesCommand { get; }
    public ICommand ClearIssueSelectionCommand { get; }
    public ICommand EnableAndCreateRestorePointCommand { get; }
    public ICommand ContinueWithoutRestorePointCommand { get; }
    public ICommand CancelRestorePointPromptCommand { get; }
    public ICommand OpenPowerTweaksCommand { get; }
    public ICommand CaptureGamingBeforeCommand { get; }
    public ICommand CaptureGamingAfterCommand { get; }
    public ICommand StopGamingCaptureCommand { get; }
    public ICommand SaveWindowsBaselineCommand { get; }
    public ICommand RecordWindowsAfterCommand { get; }
    public ICommand ClearWindowsBaselineCommand { get; }

    public bool HasScanned { get => _hasScanned; private set { if (Set(ref _hasScanned, value)) { Raise(nameof(ShowIdleStartButton)); Raise(nameof(ShowPostScanActions)); Raise(nameof(CanApplyChanges)); } } }
    public bool IsScanning { get => _isScanning; private set { if (Set(ref _isScanning, value)) NotifyBusyChanged(); } }
    public bool IsApplying { get => _isApplying; private set { if (Set(ref _isApplying, value)) NotifyBusyChanged(); } }
    public bool IsBusy => IsScanning || IsApplying;
    public bool IsNotBusy => !IsBusy;
    public bool ShowIdleStartButton => !HasScanned && !IsBusy;
    public bool ShowPostScanActions => HasScanned && !IsBusy;

    public int SelectedIssueCount => Issues.Count(i => i.IsSelected);
    public string SelectionSummary => Issues.Count > 0 ? Strings.Format("ScanSelectionCountFormat", SelectedIssueCount, Issues.Count) : "";
    public bool CanApplyChanges => !IsBusy && HasScanned && _latestSnapshot is not null && SelectedIssueCount > 0;
    public bool HasIssues => Issues.Count > 0;
    public bool IsHealthy => !IsBusy && HasScanned && _latestSnapshot is { Issues.Count: 0 };
    public bool HasFailedOps => FailedOps.Count > 0;
    public bool HasSkippedOps => SkippedOps.Count > 0;
    public bool HasWindowsPerformanceRows => WindowsPerformanceRows.Count > 0;
    public bool HasStorageRecoveryRows => StorageRecoveryRows.Count > 0;
    public bool HasScannedAreas => ScannedAreas.Count > 0;
    public bool HasWindowsBaseline => _windowsBaseline is not null;
    public bool HasWindowsAfter => _windowsAfter is not null;
    public bool IsRecordingSnapshot { get => _isRecordingSnapshot; private set { if (Set(ref _isRecordingSnapshot, value)) UpdateSnapshotCommands(); } }
    public string BaselineStatusText { get => _baselineStatusText; private set => Set(ref _baselineStatusText, value); }
    public string ComparabilityWarning { get => _comparabilityWarning; private set { if (Set(ref _comparabilityWarning, value)) Raise(nameof(HasComparabilityWarning)); } }
    public bool HasComparabilityWarning => !string.IsNullOrWhiteSpace(ComparabilityWarning);

    public int ProgressPercent { get => _progressPercent; private set => Set(ref _progressPercent, value); }
    public string ProgressStage { get => _progressStage; private set => Set(ref _progressStage, value); }
    public string Headline { get => _headline; private set => Set(ref _headline, value); }
    public string SummaryText { get => _summaryText; private set => Set(ref _summaryText, value); }

    public bool ShowRestorePointPrompt { get => _showRestorePointPrompt; private set => Set(ref _showRestorePointPrompt, value); }
    public string RestorePointPromptMessage { get => _restorePointPromptMessage; private set => Set(ref _restorePointPromptMessage, value); }

    public bool ShowBeforeAfter { get => _showBeforeAfter; private set => Set(ref _showBeforeAfter, value); }
    public bool HasRunSummary { get => _hasRunSummary; private set => Set(ref _hasRunSummary, value); }
    public string BeforeAfterSummary { get => _beforeAfterSummary; private set => Set(ref _beforeAfterSummary, value); }
    public string BeforeAfterDiskFreed { get => _beforeAfterDiskFreed; private set => Set(ref _beforeAfterDiskFreed, value); }
    public string BeforeAfterAppsRemoved { get => _beforeAfterAppsRemoved; private set => Set(ref _beforeAfterAppsRemoved, value); }
    public string BeforeAfterServicesStartup { get => _beforeAfterServicesStartup; private set => Set(ref _beforeAfterServicesStartup, value); }
    public string BeforeAfterOpsCounts { get => _beforeAfterOpsCounts; private set => Set(ref _beforeAfterOpsCounts, value); }
    public string BeforeAfterSkippedCount { get => _beforeAfterSkippedCount; private set => Set(ref _beforeAfterSkippedCount, value); }
    public bool ShowRestartBanner { get => _showRestartBanner; private set => Set(ref _showRestartBanner, value); }

    public bool ShowUltimatePerfHint { get => _showUltimatePerfHint; private set => Set(ref _showUltimatePerfHint, value); }
    public string ActivePowerPlan { get => _activePowerPlan; private set => Set(ref _activePowerPlan, value); }

    public string DiagCpu { get => _diagCpu; private set => Set(ref _diagCpu, value); }
    public string DiagRam { get => _diagRam; private set => Set(ref _diagRam, value); }
    public string DiagProcesses { get => _diagProcesses; private set => Set(ref _diagProcesses, value); }
    public string DiagCpuTemp { get => _diagCpuTemp; private set => Set(ref _diagCpuTemp, value); }
    public string DiagGpuTemp { get => _diagGpuTemp; private set => Set(ref _diagGpuTemp, value); }
    public string DiagDisk { get => _diagDisk; private set => Set(ref _diagDisk, value); }
    public string DiagSsd { get => _diagSsd; private set => Set(ref _diagSsd, value); }
    public string DiagBoot { get => _diagBoot; private set => Set(ref _diagBoot, value); }

    public bool IsCapturingGaming { get => _isCapturingGaming; private set { if (Set(ref _isCapturingGaming, value)) UpdateGamingCommands(); } }
    public string GamingStatusText { get => _gamingStatusText; private set => Set(ref _gamingStatusText, value); }

    /// <summary>Manual scan policy: opening Revifox does NOT automatically scan the PC.</summary>
    public override void Refresh()
    {
        // Intentionally manual: user clicks "Scan My PC" to start scanning.
    }

    private void LoadInitialDiagnosticsOnly()
    {
        if (Services.V1.IsSimulated)
        {
            ApplyDiagnostics(Services.V1.Backend.CollectDiagnostics());
            _diagnosticsLoaded = true;
        }
        else
        {
            var na = Strings.Get("UnavailableLabel");
            DiagCpu = "—";
            DiagRam = "—";
            DiagProcesses = "—";
            DiagCpuTemp = na;
            DiagGpuTemp = na;
            DiagDisk = "—";
            DiagSsd = "—";
            DiagBoot = na;
            ActivePowerPlan = "—";
        }
    }

    /// <summary>Loads read-only hardware diagnostics on demand when the user expands the Diagnostics card before scanning.</summary>
    public async Task EnsureDiagnosticsLoadedAsync()
    {
        if (_diagnosticsLoaded || IsBusy || IsRecordingSnapshot) return;
        _diagnosticsLoaded = true;
        try
        {
            var diag = await Task.Run(() => Services.V1.Backend.CollectDiagnostics());
            ApplyDiagnostics(diag);
        }
        catch
        {
            _diagnosticsLoaded = false;
        }
    }

    public async Task StartScanAsync()
    {
        if (IsBusy) return;
        ShowRestorePointPrompt = false;
        _cts?.Dispose();
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;

        IsScanning = true;
        ProgressPercent = 0;
        ProgressStage = Strings.Get("ScanStarting");

        var progress = new Progress<(int Percent, string Stage)>(p =>
        {
            ProgressPercent = p.Percent;
            ProgressStage = p.Stage;
        });

        try
        {
            var snap = await Services.V1.ScanBoost.ScanAsync(progress, ct);
            ApplySnapshot(snap);
        }
        catch (OperationCanceledException)
        {
            ProgressStage = Strings.Get("ScanCancelled");
        }
        catch (Exception ex)
        {
            ProgressStage = ex.Message;
        }
        finally
        {
            IsScanning = false;
            NotifyBusyChanged();
        }
    }

    public void SetAllIssuesSelected(bool selected)
    {
        foreach (var item in Issues)
            item.IsSelected = selected;
        OnIssueSelectionChanged();
    }

    public async Task BeginApplyFlowAsync()
    {
        if (!CanApplyChanges || _latestSnapshot is null) return;
        using var op = Services.V1.TryBeginOperation(); // held through the restore point and the whole apply
        if (op is null) { SummaryText = Strings.Get("OperationInProgress"); return; }

        IsApplying = true;
        ProgressPercent = 5;
        ProgressStage = Strings.Get("ScanCreatingRestorePoint");

        try
        {
            var rp = await Task.Run(() => Services.V1.Backend.AttemptCreateRestorePoint("Revifox Scan & Boost", enableProtectionIfOff: false));
            if (rp.RestorePointCreated)
            {
                await RunApplyCoreAsync(rp.Explanation);
                return;
            }

            IsApplying = false;
            RestorePointPromptMessage = rp.Explanation;
            ShowRestorePointPrompt = true;
            NotifyBusyChanged();
        }
        catch (Exception ex)
        {
            IsApplying = false;
            RestorePointPromptMessage = ex.Message;
            ShowRestorePointPrompt = true;
            NotifyBusyChanged();
        }
    }

    public async Task ContinueApplyAsync(bool enableAndCreateRp)
    {
        if (_latestSnapshot is null || IsBusy || SelectedIssueCount == 0) return;
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { SummaryText = Strings.Get("OperationInProgress"); return; }
        ShowRestorePointPrompt = false;
        IsApplying = true;

        try
        {
            var note = "";
            if (enableAndCreateRp)
            {
                ProgressPercent = 5;
                ProgressStage = Strings.Get("ScanEnablingRestorePoint");
                var rp = await Task.Run(() => Services.V1.Backend.AttemptCreateRestorePoint("Revifox Scan & Boost", enableProtectionIfOff: true));
                note = rp.Explanation;
            }
            await RunApplyCoreAsync(note);
        }
        finally
        {
            IsApplying = false;
            NotifyBusyChanged();
        }
    }

    private async Task RunApplyCoreAsync(string restorePointNote)
    {
        try
        {
            if (_latestSnapshot is null) return;
            var selectedIds = Issues.Where(i => i.IsSelected).Select(i => i.ActionId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (selectedIds.Count == 0) return;

            _cts?.Dispose();
            _cts = new CancellationTokenSource();
            var ct = _cts.Token;

            var progress = new Progress<(int Percent, string Stage)>(p =>
            {
                ProgressPercent = p.Percent;
                ProgressStage = p.Stage;
            });

            // Persist a Before baseline automatically ONLY if none exists yet (never silently overwrite).
            var preBaseline = PersistedWindowsSnapshot.FromDiagnostics(_latestSnapshot.Diagnostics, 0, "Pre-optimization baseline");
            if (Services.V1.Journal.SaveWindowsBaselineIfMissing(preBaseline))
            {
                _windowsBaseline = preBaseline;
                Raise(nameof(HasWindowsBaseline));
                UpdateSnapshotCommands();
            }

            var report = await Services.V1.ScanBoost.ApplyChangesAsync(_latestSnapshot, progress, ct, selectedIds);
            ApplySnapshot(report.After);
            ApplyBeforeAfterReport(report, restorePointNote);
            Services.V1.NotifyHistoryChanged();
        }
        catch (OperationCanceledException)
        {
            ProgressStage = Strings.Get("ScanCancelled");
        }
        catch (Exception ex)
        {
            ProgressStage = ex.Message;
        }
        finally
        {
            IsApplying = false;
            NotifyBusyChanged();
        }
    }

    private void StartGamingCapture(bool isBefore)
    {
        if (IsCapturingGaming) return;
        _capturingBefore = isBefore;

        if (Services.V1.IsSimulated)
        {
            var unavailable = GamingBenchmarkSnapshot.Unavailable(Strings.Get("UnavailableLabel"));
            if (isBefore) _gamingBefore = unavailable; else _gamingAfter = unavailable;
            GamingStatusText = unavailable.StatusNote;
            RefreshGamingComparison();
            return;
        }

        _gamingCapture?.Dispose();
        _gamingCapture = new DxgiFrameTimeCapture();
        if (_gamingCapture.Start(out var msg))
        {
            IsCapturingGaming = true;
            GamingStatusText = msg;
        }
        else
        {
            _gamingCapture.Dispose();
            _gamingCapture = null;
            var unavailable = GamingBenchmarkSnapshot.Unavailable(msg);
            if (isBefore) _gamingBefore = unavailable; else _gamingAfter = unavailable;
            GamingStatusText = msg;
            RefreshGamingComparison();
        }
    }

    private async Task StopGamingCaptureAsync()
    {
        if (!IsCapturingGaming || _gamingCapture is null) return;
        var capture = _gamingCapture;
        _gamingCapture = null;
        IsCapturingGaming = false;

        GamingBenchmarkSnapshot snap;
        try
        {
            snap = await Task.Run(() =>
            {
                var result = capture.StopAndSummarize();
                capture.Dispose();
                return result;
            });
        }
        catch (Exception ex)
        {
            capture.Dispose();
            snap = GamingBenchmarkSnapshot.Unavailable(ex.Message);
        }

        if (_capturingBefore)
        {
            _gamingBefore = snap;
            if (snap.IsAvailable) Services.V1.Journal.SaveGamingSnapshot(RevifoxJournalStore.GamingBaselineSlot, snap);
        }
        else
        {
            _gamingAfter = snap;
            if (snap.IsAvailable) Services.V1.Journal.SaveGamingSnapshot(RevifoxJournalStore.GamingAfterSlot, snap);
        }

        GamingStatusText = snap.StatusNote;
        RefreshGamingComparison();
    }

    private void RefreshGamingComparison()
    {
        GamingPerformanceRows.Clear();
        var na = Strings.Get("UnavailableLabel");
        var unchanged = Strings.Get("PerfUnchanged");
        var b = _gamingBefore;
        var a = _gamingAfter;
        var comparable = b is { IsAvailable: true } && a is { IsAvailable: true }
            && string.Equals(b.ProcessName, a.ProcessName, StringComparison.OrdinalIgnoreCase);

        var avgFps = PerformanceComparisonCalculator.CompareGamingMetric(
            b is { IsAvailable: true } ? b.AverageFps : null,
            a is { IsAvailable: true } ? a.AverageFps : null,
            comparable, "FPS", decimals: 1, higherIsBetter: true, deadband: 0.5, unchanged, na);
        GamingPerformanceRows.Add(new(Strings.Get("GamingAvgFps"), avgFps.BeforeText, avgFps.AfterText, avgFps.ChangeText, avgFps.Outcome));

        var lowFps = PerformanceComparisonCalculator.CompareGamingMetric(
            b is { IsAvailable: true } ? b.OnePercentLowFps : null,
            a is { IsAvailable: true } ? a.OnePercentLowFps : null,
            comparable, "FPS", decimals: 1, higherIsBetter: true, deadband: 0.5, unchanged, na);
        GamingPerformanceRows.Add(new(Strings.Get("GamingOnePctLow"), lowFps.BeforeText, lowFps.AfterText, lowFps.ChangeText, lowFps.Outcome));

        var frameTime = PerformanceComparisonCalculator.CompareGamingMetric(
            b is { IsAvailable: true } ? b.AverageFrameTimeMs : null,
            a is { IsAvailable: true } ? a.AverageFrameTimeMs : null,
            comparable, "ms", decimals: 2, higherIsBetter: false, deadband: 0.2, unchanged, na);
        GamingPerformanceRows.Add(new(Strings.Get("GamingFrameTime"), frameTime.BeforeText, frameTime.AfterText, frameTime.ChangeText, frameTime.Outcome));

        var stutter = PerformanceComparisonCalculator.CompareGamingMetric(
            b is { IsAvailable: true } ? b.StutterPercent : null,
            a is { IsAvailable: true } ? a.StutterPercent : null,
            comparable, "%", decimals: 2, higherIsBetter: false, deadband: 0.1, unchanged, na);
        GamingPerformanceRows.Add(new(Strings.Get("GamingStutter"), stutter.BeforeText, stutter.AfterText, stutter.ChangeText, stutter.Outcome));
    }

    private void ApplySnapshot(ScanBoostSnapshot snap)
    {
        _latestSnapshot = snap;
        HasScanned = true;

        Issues.Clear();
        foreach (var issue in snap.Issues)
        {
            var isNotRev = issue.Reversibility != ActionReversibility.Reversible;
            var rev = isNotRev ? Strings.Get("NotReversibleLabel") : Strings.Get("ReversibleLabel");
            var statusLabel = FormatScanStatus(issue.Status);
            var catLabel = issue.Category switch
            {
                OptimizationCategory.Performance => Strings.Get("CategoryPerformance"),
                OptimizationCategory.Debloating => Strings.Get("CategoryDebloating"),
                OptimizationCategory.StorageCleanup => Strings.Get("CategoryStorageCleanup"),
                _ => Strings.Get("CategoryPerformance"),
            };
            Issues.Add(new DetectedIssueRow(issue.ActionId, issue.AreaId, issue.Title, issue.Detail, statusLabel, catLabel, rev, isNotRev, OnIssueSelectionChanged));
        }

        ScannedAreas.Clear();
        foreach (var area in snap.ScannedAreas)
        {
            var statusLabel = FormatScanStatus(area.Status);
            var hasActionable = area.Status is ScanAreaStatus.ActionNeeded or ScanAreaStatus.Recommended;
            ScannedAreas.Add(new ScannedAreaRow(area.Title, statusLabel, area.Summary, hasActionable));
        }

        ApplyDiagnostics(snap.Diagnostics);

        var actionCount = snap.Issues.Count(i => i.Status == ScanAreaStatus.ActionNeeded);
        var recCount = snap.Issues.Count(i => i.Status == ScanAreaStatus.Recommended);
        var maintCount = snap.Issues.Count(i => i.Status == ScanAreaStatus.Maintenance);
        var optCount = snap.Issues.Count(i => i.Status == ScanAreaStatus.Optional);

        if (snap.Issues.Count == 0)
        {
            Headline = Strings.Get("ScanAllHealthyHeadline");
            SummaryText = Strings.Get("ScanAllHealthySubtitle");
        }
        else if (actionCount == 0 && recCount == 0)
        {
            Headline = Strings.Format("ScanOptionalOnlyHeadline", snap.Issues.Count);
            SummaryText = BuildStatusBreakdownSummary(actionCount, recCount, maintCount, optCount);
        }
        else
        {
            Headline = Strings.Format("ScanIssuesHeadline", snap.Issues.Count);
            SummaryText = BuildStatusBreakdownSummary(actionCount, recCount, maintCount, optCount);
        }

        Raise(nameof(HasIssues));
        Raise(nameof(IsHealthy));
        Raise(nameof(HasScannedAreas));
        OnIssueSelectionChanged();
    }

    private static string FormatScanStatus(ScanAreaStatus status) => status switch
    {
        ScanAreaStatus.ActionNeeded => Strings.Get("ScanStatusIssues"),
        ScanAreaStatus.Recommended => Strings.Get("ScanStatusRecommended"),
        ScanAreaStatus.Optional => Strings.Get("ScanStatusOptional"),
        ScanAreaStatus.Maintenance => Strings.Get("ScanStatusMaintenance"),
        ScanAreaStatus.Healthy => Strings.Get("ScanStatusHealthy"),
        ScanAreaStatus.Informational => Strings.Get("ScanStatusInfo"),
        _ => Strings.Get("ScanStatusUnavailable"),
    };

    private static string BuildStatusBreakdownSummary(int actionNeeded, int recommended, int maintenance, int optional)
    {
        var parts = new List<string>(4);
        if (actionNeeded > 0) parts.Add($"{actionNeeded} {Strings.Get("ScanStatusIssues")}");
        if (recommended > 0) parts.Add($"{recommended} {Strings.Get("ScanStatusRecommended")}");
        if (maintenance > 0) parts.Add($"{maintenance} {Strings.Get("ScanStatusMaintenance")}");
        if (optional > 0) parts.Add($"{optional} {Strings.Get("ScanStatusOptional")}");
        return parts.Count > 0
            ? $"{string.Join(" · ", parts)}. {Strings.Get("ScanSelectedNoneHint")}"
            : Strings.Get("ScanSelectedNoneHint");
    }

    private void ApplyDiagnostics(DiagnosticsSnapshot d)
    {
        _diagnosticsLoaded = true;
        DiagCpu = PerformanceComparisonCalculator.FormatPercent(d.CpuUsagePercent, 1);
        DiagRam = PerformanceComparisonCalculator.FormatRamOfTotal(d.RamUsedGb, d.RamTotalGb, d.RamUsagePercent);
        DiagProcesses = d.BackgroundProcessCount > 0 ? d.BackgroundProcessCount.ToString(CultureInfo.InvariantCulture) : Strings.Get("UnavailableLabel");
        DiagCpuTemp = d.CpuTempCelsius.HasValue ? $"{d.CpuTempCelsius.Value.ToString("0.0", CultureInfo.InvariantCulture)} °C" : Strings.Get("UnavailableLabel");
        DiagGpuTemp = d.GpuTempCelsius.HasValue ? $"{d.GpuTempCelsius.Value.ToString("0.0", CultureInfo.InvariantCulture)} °C" : Strings.Get("UnavailableLabel");
        DiagDisk = d.SystemDriveSummary;
        DiagSsd = d.SsdHealthStatus;
        DiagBoot = d.BootTimeSeconds.HasValue ? PerformanceComparisonCalculator.FormatSeconds(d.BootTimeSeconds.Value) : Strings.Get("UnavailableLabel");
        ActivePowerPlan = d.ActivePowerPlanName;
        ShowUltimatePerfHint = d.UltimatePerformanceAvailable;

        HeavyProcesses.Clear();
        foreach (var p in d.TopProcesses)
            HeavyProcesses.Add(new ProcessRow(p.Name, p.Pid, $"{p.MemoryMb.ToString("0.0", CultureInfo.InvariantCulture)} MB"));
    }

    private void ApplyBeforeAfterReport(BeforeAfterReport report, string restorePointNote)
    {
        ShowBeforeAfter = true;
        HasRunSummary = true;
        ShowRestartBanner = report.RestartRecommended;
        BeforeAfterDiskFreed = WinUtilTweakEngine.FormatBytes(report.ActualDiskSpaceRecoveredBytes);
        BeforeAfterAppsRemoved = report.AppsRemoved.Count.ToString(CultureInfo.InvariantCulture);
        BeforeAfterServicesStartup = $"{report.ServicesChanged.Count + report.StartupItemsChanged.Count}";
        BeforeAfterOpsCounts = $"{report.SucceededCount} / {report.FailedCount}";
        BeforeAfterSkippedCount = report.SkippedCount.ToString(CultureInfo.InvariantCulture);
        BeforeAfterSummary = string.IsNullOrWhiteSpace(restorePointNote)
            ? Strings.Format("ScanBeforeAfterLine", report.Before.Issues.Count, report.After.Issues.Count)
            : Strings.Format("ScanBeforeAfterLine", report.Before.Issues.Count, report.After.Issues.Count) + " " + restorePointNote;

        CompletedOps.Clear();
        foreach (var op in report.CompletedOperations) CompletedOps.Add(op);
        FailedOps.Clear();
        foreach (var op in report.FailedOperations) FailedOps.Add(op);
        SkippedOps.Clear();
        if (report.SkippedOperations is not null)
        {
            foreach (var op in report.SkippedOperations) SkippedOps.Add(op);
        }

        // Persistent Before & After workflow: do NOT treat an immediate post-apply reading as the final performance result.
        // Update storage recovery from this run and refresh comparison against the persistent baseline (if After exists).
        StorageRecoveryRows.Clear();
        var bd = report.Before.Diagnostics;
        var ad = report.After.Diagnostics;
        var unchanged = Strings.Get("PerfUnchanged");
        var reclaimedSuffix = Strings.Get("PerfReclaimedSuffix");
        var storage = PerformanceComparisonCalculator.CompareStorageRecovery(bd.SystemDriveFreeGb, ad.SystemDriveFreeGb, report.ActualDiskSpaceRecoveredBytes, unchanged, reclaimedSuffix);
        StorageRecoveryRows.Add(new(Strings.Get("DiagDiskCap"), storage.BeforeText, storage.AfterText, storage.ChangeText, storage.Outcome));

        RefreshWindowsComparison();

        Raise(nameof(HasFailedOps));
        Raise(nameof(HasSkippedOps));
        Raise(nameof(HasWindowsPerformanceRows));
        Raise(nameof(HasStorageRecoveryRows));
    }

    private void LoadPersistedSnapshots()
    {
        _windowsBaseline = Services.V1.Journal.LoadWindowsSnapshot(RevifoxJournalStore.WindowsBaselineSlot);
        _windowsAfter = Services.V1.Journal.LoadWindowsSnapshot(RevifoxJournalStore.WindowsAfterSlot);
        _gamingBefore = Services.V1.Journal.LoadGamingSnapshot(RevifoxJournalStore.GamingBaselineSlot);
        _gamingAfter = Services.V1.Journal.LoadGamingSnapshot(RevifoxJournalStore.GamingAfterSlot);
        if (_windowsBaseline is not null) ShowBeforeAfter = true;
        RefreshWindowsComparison();
        RefreshGamingComparison();
    }

    public async Task RecordWindowsSnapshotAsync(bool isBaseline)
    {
        if (IsBusy || IsRecordingSnapshot) return;
        IsRecordingSnapshot = true;
        try
        {
            var diag = await Task.Run(() => Services.V1.Backend.CollectDiagnostics());
            var snap = PersistedWindowsSnapshot.FromDiagnostics(diag, 0, isBaseline ? "Manual baseline" : "After normal PC usage");
            if (isBaseline)
            {
                Services.V1.Journal.SaveWindowsSnapshot(RevifoxJournalStore.WindowsBaselineSlot, snap);
                Services.V1.Journal.DeleteSnapshot(RevifoxJournalStore.WindowsAfterSlot);
                _windowsBaseline = snap;
                _windowsAfter = null;
            }
            else
            {
                Services.V1.Journal.SaveWindowsSnapshot(RevifoxJournalStore.WindowsAfterSlot, snap);
                _windowsAfter = snap;
            }
            ShowBeforeAfter = true;
            ApplyDiagnostics(diag);
            RefreshWindowsComparison();
        }
        catch (Exception ex)
        {
            BaselineStatusText = ex.Message;
        }
        finally
        {
            IsRecordingSnapshot = false;
        }
    }

    public void ClearWindowsBaseline()
    {
        Services.V1.Journal.DeleteSnapshot(RevifoxJournalStore.WindowsBaselineSlot);
        Services.V1.Journal.DeleteSnapshot(RevifoxJournalStore.WindowsAfterSlot);
        _windowsBaseline = null;
        _windowsAfter = null;
        RefreshWindowsComparison();
    }

    private void RefreshWindowsComparison()
    {
        WindowsPerformanceRows.Clear();
        ComparabilityWarning = "";
        var na = Strings.Get("UnavailableLabel");
        var unchanged = Strings.Get("PerfUnchanged");
        var info = Strings.Get("PerfInformational");
        var inconclusive = Strings.Get("PerfInconclusive");

        if (_windowsBaseline is null)
        {
            BaselineStatusText = Strings.Get("PerfNoBaselineHint");
        }
        else if (_windowsAfter is null)
        {
            var bTime = _windowsBaseline.CapturedAtUtc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);
            BaselineStatusText = Strings.Format("PerfBaselineOnlyFormat", bTime);
            WindowsPerformanceRows.Add(new(Strings.Get("DiagCpuUsage"), PerformanceComparisonCalculator.FormatPercent(_windowsBaseline.CpuUsagePercent, 1), na, na, ComparisonOutcome.Unavailable));
            WindowsPerformanceRows.Add(new(Strings.Get("DiagRamUsage"), PerformanceComparisonCalculator.FormatRam(_windowsBaseline.RamUsedGb, _windowsBaseline.RamUsagePercent), na, na, ComparisonOutcome.Unavailable));
            WindowsPerformanceRows.Add(new(Strings.Get("DiagProcesses"), _windowsBaseline.BackgroundProcessCount > 0 ? _windowsBaseline.BackgroundProcessCount.ToString(CultureInfo.InvariantCulture) : na, na, na, ComparisonOutcome.Unavailable));
            WindowsPerformanceRows.Add(new(Strings.Get("DiagBootTime"), _windowsBaseline.BootTimeSeconds.HasValue ? PerformanceComparisonCalculator.FormatSeconds(_windowsBaseline.BootTimeSeconds.Value) : na, na, na, ComparisonOutcome.Unavailable));
        }
        else
        {
            var bTime = _windowsBaseline.CapturedAtUtc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);
            var aTime = _windowsAfter.CapturedAtUtc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);
            BaselineStatusText = Strings.Format("PerfBaselineComparedFormat", bTime, aTime);

            var (comparable, note) = PerformanceComparisonCalculator.AssessComparability(_windowsBaseline, _windowsAfter);
            if (!comparable) ComparabilityWarning = note;

            var cpu = PerformanceComparisonCalculator.CompareCpuWithConditions(_windowsBaseline, _windowsAfter, unchanged, inconclusive);
            WindowsPerformanceRows.Add(new(Strings.Get("DiagCpuUsage"), cpu.BeforeText, cpu.AfterText, cpu.ChangeText, cpu.Outcome));

            var ram = PerformanceComparisonCalculator.CompareRamWithConditions(_windowsBaseline, _windowsAfter, unchanged, inconclusive);
            WindowsPerformanceRows.Add(new(Strings.Get("DiagRamUsage"), ram.BeforeText, ram.AfterText, ram.ChangeText, ram.Outcome));

            var procs = PerformanceComparisonCalculator.CompareProcessCount(_windowsBaseline.BackgroundProcessCount, _windowsAfter.BackgroundProcessCount, unchanged, info, na);
            WindowsPerformanceRows.Add(new(Strings.Get("DiagProcesses"), procs.BeforeText, procs.AfterText, procs.ChangeText, procs.Outcome));

            var boot = PerformanceComparisonCalculator.CompareBootTime(_windowsBaseline.BootTimeSeconds, _windowsAfter.BootTimeSeconds, unchanged, na);
            WindowsPerformanceRows.Add(new(Strings.Get("DiagBootTime"), boot.BeforeText, boot.AfterText, boot.ChangeText, boot.Outcome));
        }

        Raise(nameof(HasWindowsBaseline));
        Raise(nameof(HasWindowsAfter));
        Raise(nameof(HasWindowsPerformanceRows));
        UpdateSnapshotCommands();
    }

    private void UpdateSnapshotCommands()
    {
        ((RelayCommand)SaveWindowsBaselineCommand).Changed();
        ((RelayCommand)RecordWindowsAfterCommand).Changed();
        ((RelayCommand)ClearWindowsBaselineCommand).Changed();
    }

    private void OnIssueSelectionChanged()
    {
        Raise(nameof(SelectedIssueCount));
        Raise(nameof(SelectionSummary));
        Raise(nameof(CanApplyChanges));
        ((RelayCommand)ApplyChangesCommand).Changed();
        ((RelayCommand)SelectAllIssuesCommand).Changed();
        ((RelayCommand)ClearIssueSelectionCommand).Changed();
    }

    private void UpdateGamingCommands()
    {
        ((RelayCommand)CaptureGamingBeforeCommand).Changed();
        ((RelayCommand)CaptureGamingAfterCommand).Changed();
        ((RelayCommand)StopGamingCaptureCommand).Changed();
    }

    private void NotifyBusyChanged()
    {
        Raise(nameof(IsBusy));
        Raise(nameof(IsNotBusy));
        Raise(nameof(ShowIdleStartButton));
        Raise(nameof(ShowPostScanActions));
        Raise(nameof(CanApplyChanges));
        Raise(nameof(HasIssues));
        Raise(nameof(IsHealthy));
        ((RelayCommand)ScanMyPcCommand).Changed();
        ((RelayCommand)RescanCommand).Changed();
        ((RelayCommand)CancelCommand).Changed();
        ((RelayCommand)ApplyChangesCommand).Changed();
        ((RelayCommand)SelectAllIssuesCommand).Changed();
        ((RelayCommand)ClearIssueSelectionCommand).Changed();
        ((RelayCommand)EnableAndCreateRestorePointCommand).Changed();
        ((RelayCommand)ContinueWithoutRestorePointCommand).Changed();
        UpdateSnapshotCommands();
    }

    public override void Dispose()
    {
        _gamingCapture?.Dispose();
        _cts?.Cancel();
        _cts?.Dispose();
        base.Dispose();
    }
}
