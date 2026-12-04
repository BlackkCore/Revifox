using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Windows.Input;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Ipc.Contracts;
using Revifox.Updater;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed record WinGetRowModel(string Name, string Version, string? Update)
{
    public bool HasUpdate => Update is not null;
    public string AutomationName => Update is null ? $"{Name}, {Version}" : $"{Name}, {Version}. {Update}";
}

public sealed record RevertAllRowModel(string ChangeId, string Title, string Verdict, string Explanation)
{
    public string SummaryLine => $"{Title} ({Verdict}): {Explanation}";
}

public sealed class SettingsViewModel : ScreenViewModel
{
    public const int MaxConfigChars = 64 * 1024, MaxConfigIds = 200, MaxIdLength = 128;
    public const int AppsPageSize = 25;

    private WinGetModel _winGet = new([], WinGetStatus.NotChecked);
    private bool _winGetBusy, _winGetAsked;
    private int _appsVisible = AppsPageSize;
    private CancellationTokenSource? _winGetCts;
    private IReadOnlyList<string> _imported = [];
    private string _configStatus = "", _configSummary = "";

    // E6 + L8 Revert Everything state
    private bool _revertBusy, _hasRevertPreview, _confirmRevertAll;
    private string _revertStatus = "", _revertSummary = "";
    private IReadOnlyList<RevertAllRowModel> _revertItems = [];

    // E7 GitHub Releases update state
    private bool _updateBusy, _confirmInstallUpdate;
    private string _updateStatus = "", _updateReleaseNotes = "", _updateAvailableLine = "";
    private AvailableReleaseInfo? _availableRelease;

    public SettingsViewModel(AppServices s) : base(s)
    {
        CheckNowCommand = new RelayCommand(_ => _ = CheckNowAsync(), _ => !WinGetBusy);
        ShowMoreAppsCommand = new RelayCommand(_ => { _appsVisible += AppsPageSize; BuildWinGet(); }, _ => CanShowMoreApps);
        ExportCommand = new RelayCommand(_ => _ = ExportAsync(), _ => ConfigAvailable);
        ImportCommand = new RelayCommand(_ => Import(), _ => ConfigAvailable);
        ImportReviewCommand = new RelayCommand(_ => { Services.PendingReview = new ReviewHandoff(_imported, [], PreTick: false); Services.Navigate("review"); }, _ => _imported.Count > 0);
        OpenLinkCommand = new RelayCommand(p => Services.OpenLink((string)p!));

        PreviewRevertAllCommand = new RelayCommand(_ => _ = PreviewRevertAllAsync(), _ => CanRevertAll && !RevertBusy);
        ExecuteRevertAllCommand = new RelayCommand(_ => _ = ExecuteRevertAllAsync(), _ => CanRevertAll && !RevertBusy && HasRevertPreview && ConfirmRevertAll);
        CancelRevertAllCommand = new RelayCommand(_ => ClearRevertPreview(), _ => !RevertBusy && HasRevertPreview);

        CheckForUpdatesCommand = new RelayCommand(_ => _ = CheckForUpdatesAsync(), _ => !UpdateBusy);
        DownloadAndInstallUpdateCommand = new RelayCommand(_ => _ = DownloadAndInstallUpdateAsync(), _ => !UpdateBusy && HasAvailableUpdate && ConfirmInstallUpdate);
    }

    // About card: the addresses come from Branding only.
    public ICommand OpenLinkCommand { get; }
    public string Credits => Branding.Credits;
    public string TelegramUrl => Branding.TelegramUrl;
    public string CommunityWebsiteUrl => Branding.CommunityWebsiteUrl;
    public string ProductWebsiteUrl => Branding.ProductWebsiteUrl;
    public bool HasProductWebsite => Branding.ProductWebsiteUrl.Length > 0;
    public string ProductWebsiteLine => Strings.Get("AboutProductWebsite").Replace("{0}", HasProductWebsite ? Branding.ProductWebsiteUrl : Strings.Get("AboutComingSoon"));

    public override void Dispose()
    {
        _winGetCts?.Cancel();
        _winGetCts?.Dispose();
        base.Dispose();
    }

    public override string Key => "settings";
    public override string GroupKey => "NavGroupApp";
    public override string Title => Strings.Get("NavSettings");
    public override SymbolRegular Symbol => SymbolRegular.Settings24;

    public AppSettings Settings => Services.Settings;

    public bool IsSimple { get => Settings.Mode == UiMode.Simple; set { if (value) Choose(UiMode.Simple); } }
    public bool IsAdvancedMode { get => Settings.Mode == UiMode.Advanced; set { if (value) Choose(UiMode.Advanced); } }
    public bool ThemeSystem { get => Settings.Theme == ThemeChoice.System; set { if (value) Settings.Theme = ThemeChoice.System; Raise(nameof(ThemeSystem)); Raise(nameof(ThemeLight)); Raise(nameof(ThemeDark)); } }
    public bool ThemeLight { get => Settings.Theme == ThemeChoice.Light; set { if (value) Settings.Theme = ThemeChoice.Light; Raise(nameof(ThemeSystem)); Raise(nameof(ThemeLight)); Raise(nameof(ThemeDark)); } }
    public bool ThemeDark { get => Settings.Theme == ThemeChoice.Dark; set { if (value) Settings.Theme = ThemeChoice.Dark; Raise(nameof(ThemeSystem)); Raise(nameof(ThemeLight)); Raise(nameof(ThemeDark)); } }
    public bool LangEn { get => Settings.Language == "en"; set { if (value) Settings.Language = "en"; } }
    public bool LangFa { get => Settings.Language == "fa"; set { if (value) Settings.Language = "fa"; } }

    public IReadOnlyList<string> Facts { get; private set; } = [];
    public string WatcherLine { get; private set; } = "";
    public string CatalogLine { get; private set; } = "";
    public string DataSourceLine => Strings.Get(Services.Data.Source == DataSource.Fixture ? "SourceFixture" : "SourceLive");
    public string EngineLine => Strings.Get(Services.DiagnosisOnly ? "Engine_DiagnosisOnly" : _engineLive == true && Services.Engine.Connection == EngineConnection.Connected ? "Engine_ConnectedLive" : "Engine_" + Services.Engine.Connection);

    // ---- E6 + L8: Revert Everything (preview -> explicit confirmation -> live newest-first revert)

    public bool CanRevertAll => !Services.DiagnosisOnly && !Services.Engine.IsDiagnosisOnly && Services.Engine is not PortableDiagnosisOnlyEngineClient and not PrivateDiagnosisOnlyEngineClient;
    public RelayCommand PreviewRevertAllCommand { get; }
    public RelayCommand ExecuteRevertAllCommand { get; }
    public RelayCommand CancelRevertAllCommand { get; }
    public bool RevertBusy { get => _revertBusy; private set { if (Set(ref _revertBusy, value)) { PreviewRevertAllCommand.Changed(); ExecuteRevertAllCommand.Changed(); CancelRevertAllCommand.Changed(); } } }
    public bool HasRevertPreview { get => _hasRevertPreview; private set { if (Set(ref _hasRevertPreview, value)) { ExecuteRevertAllCommand.Changed(); CancelRevertAllCommand.Changed(); } } }
    public bool ConfirmRevertAll { get => _confirmRevertAll; set { if (Set(ref _confirmRevertAll, value)) ExecuteRevertAllCommand.Changed(); } }
    public string RevertStatus { get => _revertStatus; private set { if (Set(ref _revertStatus, value)) Raise(nameof(HasRevertStatus)); } }
    public bool HasRevertStatus => RevertStatus.Length > 0;
    public string RevertSummary { get => _revertSummary; private set { if (Set(ref _revertSummary, value)) Raise(nameof(HasRevertSummary)); } }
    public bool HasRevertSummary => RevertSummary.Length > 0;
    public IReadOnlyList<RevertAllRowModel> RevertItems { get => _revertItems; private set { if (Set(ref _revertItems, value)) Raise(nameof(HasRevertItems)); } }
    public bool HasRevertItems => RevertItems.Count > 0;

    public void ClearRevertPreview()
    {
        HasRevertPreview = false;
        ConfirmRevertAll = false;
        RevertSummary = "";
        RevertItems = [];
    }

    public async Task PreviewRevertAllAsync()
    {
        if (!CanRevertAll || RevertBusy) return;
        RevertBusy = true;
        RevertStatus = "";
        ClearRevertPreview();
        try
        {
            var r = await Services.Engine.PlanRevertAllAsync("revert-preview-" + Guid.NewGuid().ToString("N"), CancellationToken.None);
            var titles = Services.Data.LoadReview().Options.ToDictionary(o => o.EntryId, o => o.Title);
            RevertItems = [.. r.Items.Select(i => new RevertAllRowModel(i.ChangeId, titles.GetValueOrDefault(i.EntryId, i.EntryId), Strings.Get("Verdict_" + i.Verdict), i.Explanation))];
            if (r.Items.Count == 0)
            {
                RevertStatus = Strings.Get("RevertAllNothingToRevert");
                HasRevertPreview = false;
            }
            else
            {
                RevertSummary = Fmt.S("RevertAllPreviewFormat", r.RestoredCount, r.AlreadyCleanCount, r.SkippedOrUnchangedCount, r.FailedCount);
                HasRevertPreview = true;
            }
        }
        catch (EngineNotDryRunException)
        {
            RevertStatus = Strings.Get("PlanNotDryRun");
        }
        catch (EngineUnavailableException)
        {
            RevertStatus = Strings.Get("EngineUnavailable");
        }
        finally
        {
            RevertBusy = false;
            RaiseOptIn();
        }
    }

    public async Task ExecuteRevertAllAsync()
    {
        if (!CanRevertAll || RevertBusy || !HasRevertPreview || !ConfirmRevertAll) return;
        RevertBusy = true;
        try
        {
            var r = await Services.Engine.RevertAllAsync("revert-all-" + Guid.NewGuid().ToString("N"), CancellationToken.None);
            var titles = Services.Data.LoadReview().Options.ToDictionary(o => o.EntryId, o => o.Title);
            RevertItems = [.. r.Items.Select(i => new RevertAllRowModel(i.ChangeId, titles.GetValueOrDefault(i.EntryId, i.EntryId), Strings.Get("Verdict_" + i.Verdict), i.Explanation))];
            RevertSummary = Fmt.S("RevertAllResultSummaryFormat", r.RestoredCount, r.AlreadyCleanCount, r.SkippedOrUnchangedCount, r.FailedCount);
            RevertStatus = Strings.Get(r.AllClean ? "RevertAllDoneClean" : "RevertAllDonePartial");
            HasRevertPreview = false;
            ConfirmRevertAll = false;
        }
        catch (EngineNotLiveException)
        {
            RevertStatus = Strings.Get("RevertAllNotLive");
        }
        catch (EngineUnavailableException)
        {
            RevertStatus = Strings.Get("EngineUnavailable");
        }
        finally
        {
            RevertBusy = false;
            await ReadEngineModeAsync();
        }
    }

    // ---- E7: GitHub Releases update system

    public RelayCommand CheckForUpdatesCommand { get; }
    public RelayCommand DownloadAndInstallUpdateCommand { get; }
    public bool AutoCheckUpdates { get => Settings.AutoCheckUpdates; set { Settings.AutoCheckUpdates = value; Raise(nameof(AutoCheckUpdates)); } }
    public bool IncludePrereleases { get => Settings.IncludePrereleases; set { Settings.IncludePrereleases = value; Raise(nameof(IncludePrereleases)); } }
    public bool UpdatesConfigured => Services.Updates.IsConfigured;
    public string CurrentVersionLine => Fmt.S("UpdatesCurrentVersionFormat", Services.Updates.CurrentVersion);
    public bool UpdateBusy { get => _updateBusy; private set { if (Set(ref _updateBusy, value)) { CheckForUpdatesCommand.Changed(); DownloadAndInstallUpdateCommand.Changed(); } } }
    public bool HasAvailableUpdate => _availableRelease is not null;
    public string UpdateStatus { get => _updateStatus; private set { if (Set(ref _updateStatus, value)) Raise(nameof(HasUpdateStatus)); } }
    public bool HasUpdateStatus => UpdateStatus.Length > 0;
    public string UpdateAvailableLine { get => _updateAvailableLine; private set { if (Set(ref _updateAvailableLine, value)) Raise(nameof(HasAvailableUpdate)); } }
    public string UpdateReleaseNotes { get => _updateReleaseNotes; private set { if (Set(ref _updateReleaseNotes, value)) Raise(nameof(HasUpdateReleaseNotes)); } }
    public bool HasUpdateReleaseNotes => UpdateReleaseNotes.Length > 0;
    public bool ConfirmInstallUpdate { get => _confirmInstallUpdate; set { if (Set(ref _confirmInstallUpdate, value)) DownloadAndInstallUpdateCommand.Changed(); } }

    public async Task CheckForUpdatesAsync(CancellationToken ct = default)
    {
        if (UpdateBusy) return;
        UpdateBusy = true;
        _availableRelease = null;
        ConfirmInstallUpdate = false;
        UpdateAvailableLine = "";
        UpdateReleaseNotes = "";
        Raise(nameof(HasAvailableUpdate));
        try
        {
            var res = await Services.Updates.CheckForUpdatesAsync(IncludePrereleases, ct);
            switch (res.Status)
            {
                case GitHubUpdateCheckStatus.NotConfigured:
                    UpdateStatus = Strings.Get("UpdatesNotConfigured");
                    break;
                case GitHubUpdateCheckStatus.UpToDate:
                    UpdateStatus = Fmt.S("UpdatesUpToDateFormat", Services.Updates.CurrentVersion);
                    break;
                case GitHubUpdateCheckStatus.UpdateAvailable when res.Available is { } rel:
                    _availableRelease = rel;
                    var channel = Strings.Get(rel.IsPrerelease ? "UpdatesChannelPrerelease" : "UpdatesChannelStable");
                    UpdateAvailableLine = Fmt.S("UpdatesAvailableFormat", rel.Version.ToString(), channel, FormatBytes(rel.InstallerSizeBytes));
                    UpdateReleaseNotes = rel.ReleaseNotes;
                    UpdateStatus = Fmt.S("UpdatesFoundStatusFormat", rel.Version.ToString());
                    break;
                case GitHubUpdateCheckStatus.RateLimited:
                    UpdateStatus = res.RateLimitResetUtc is { } reset
                        ? Fmt.S("UpdatesRateLimitedUntilFormat", reset.ToLocalTime().ToString("t", CultureInfo.CurrentCulture))
                        : Strings.Get("UpdatesRateLimited");
                    break;
                default:
                    UpdateStatus = Strings.Get("UpdatesOfflineOrError");
                    break;
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            UpdateBusy = false;
            Raise(nameof(HasAvailableUpdate));
            DownloadAndInstallUpdateCommand.Changed();
        }
    }

    public async Task DownloadAndInstallUpdateAsync(CancellationToken ct = default)
    {
        if (UpdateBusy || _availableRelease is not { } rel || !ConfirmInstallUpdate) return;
        UpdateBusy = true;
        UpdateStatus = Fmt.S("UpdatesDownloadingFormat", rel.Version.ToString());
        try
        {
            var verified = await Services.Updates.DownloadAndVerifyAsync(rel, ct);
            if (verified.Status != GitHubDownloadVerifyStatus.ReadyToInstall || string.IsNullOrWhiteSpace(verified.VerifiedMsiPath))
            {
                UpdateStatus = Fmt.S("UpdatesVerifyFailedFormat", verified.Message);
                return;
            }

            UpdateStatus = Services.Updates.LaunchVerifiedInstaller(verified.VerifiedMsiPath, verified.ActualSha256 ?? "")
                ? Fmt.S("UpdatesInstallerLaunchedFormat", rel.Version.ToString())
                : Strings.Get("UpdatesInstallerLaunchFailed");
        }
        catch (OperationCanceledException) { }
        finally
        {
            UpdateBusy = false;
        }
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024L * 1024) return $"{bytes / 1024.0:0.#} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024):0.#} MB";
        return $"{bytes / (1024.0 * 1024 * 1024):0.##} GB";
    }

    // ---- "Allow Revifox to make changes" (opt-in)

    private bool? _engineLive;
    private bool? _requestedThisSession;
    private bool _optInBusy;
    private string _optInStatus = "";

    public bool ApplyOptInAvailable => Services.OptInVerb is not null;
    public bool ApplyOptInEnabled => ApplyOptInAvailable && !_optInBusy;
    public bool ApplyOptInOn
    {
        get => _requestedThisSession ?? _engineLive == true;
        set { if (value != ApplyOptInOn) _ = SetApplyOptInAsync(value); Raise(nameof(ApplyOptInOn)); }
    }
    public string ApplyOptInStatus { get => _optInStatus; private set { if (Set(ref _optInStatus, value)) Raise(nameof(HasApplyOptInStatus)); } }
    public bool HasApplyOptInStatus => ApplyOptInStatus.Length > 0;
    public string ApplyModeLine => !ApplyOptInAvailable ? "" : Strings.Get(_engineLive switch { true => "ApplyOptInMode_Live", false => "ApplyOptInMode_DryRun", null => "ApplyOptInMode_Unknown" });
    public string ApplyOptInNote =>
        !ApplyOptInAvailable ? Strings.Get(Services.DiagnosisOnly ? "ApplyOptInDiagnosisOnly" : Services.Data.Source == DataSource.Fixture ? "ApplyOptInFixture" : "ApplyOptInPortable")
        : _requestedThisSession == true && _engineLive == false ? Strings.Get("ApplyOptInStillPreview")
        : _requestedThisSession == false && _engineLive == true ? Strings.Get("ApplyOptInStillLive")
        : "";
    public bool HasApplyOptInNote => ApplyOptInNote.Length > 0;

    public async Task SetApplyOptInAsync(bool on)
    {
        if (Services.OptInVerb is not { } verb || _optInBusy) return;
        _optInBusy = true;
        RaiseOptIn();
        try
        {
            var outcome = await verb.SetApplyOptInAsync(on, CancellationToken.None);
            ApplyOptInStatus = Strings.Get("ApplyOptInResult_" + outcome);
            if (outcome == ElevatedVerbOutcome.Succeeded)
            {
                _requestedThisSession = on;
                Services.SetApplySuppressed(!on);
            }
        }
        finally { _optInBusy = false; }
        await ReadEngineModeAsync();
    }

    public async Task ReadEngineModeAsync()
    {
        try
        {
            var status = await Services.Engine.GetStatusAsync(CancellationToken.None);
            _engineLive = Services.Engine.Connection == EngineConnection.Connected && !status.DryRun;
        }
        catch (EngineUnavailableException) { _engineLive = null; }
        RaiseOptIn();
    }

    private void RaiseOptIn()
    {
        foreach (var name in new[] { nameof(ApplyOptInOn), nameof(ApplyOptInEnabled), nameof(ApplyModeLine), nameof(ApplyOptInNote), nameof(HasApplyOptInNote), nameof(EngineLine) }) Raise(name);
    }

    // ---- configuration file

    public bool ConfigAvailable => Services.ConfigFiles.Available;
    public RelayCommand ExportCommand { get; }
    public RelayCommand ImportCommand { get; }
    public RelayCommand ImportReviewCommand { get; }
    public Func<string, bool>? SaveText { get; set; }
    public Func<string?>? OpenText { get; set; }
    public string ConfigStatus { get => _configStatus; private set => Set(ref _configStatus, value); }
    public string ConfigSummary { get => _configSummary; private set { if (Set(ref _configSummary, value)) Raise(nameof(HasConfigSummary)); } }
    public bool HasConfigSummary => ConfigSummary.Length > 0;
    public string ConfigNote => Strings.Get(ConfigAvailable ? "ConfigIntro" : "ConfigUnavailable");

    public async Task ExportAsync()
    {
        if (!ConfigAvailable) return;
        var ids = new List<string>();
        try
        {
            var status = await Services.Engine.GetStatusAsync(CancellationToken.None);
            ids.AddRange(status.Changes.Where(c => c.State is WireChangeState.Applied or WireChangeState.Verified).Select(c => c.EntryId).Distinct(StringComparer.Ordinal));
        }
        catch (EngineUnavailableException) { }
        var text = Services.ConfigFiles.Export(new ConfigDocument(1, null, ids, null, []));
        ConfigStatus = text is not null && SaveText?.Invoke(text) == true ? Fmt.S("ConfigSavedFormat", ids.Count) : Strings.Get("ConfigNotSaved");
    }

    public void Import()
    {
        if (!ConfigAvailable) return;
        var text = OpenText?.Invoke();
        if (text is null) return;
        _imported = [];
        ConfigSummary = "";
        var doc = text.Length <= MaxConfigChars ? Services.ConfigFiles.Import(text).Document : null;
        if (doc is null) ConfigStatus = Strings.Get("ConfigRefused");
        else
        {
            var offered = Services.Data.LoadReview().Options.Select(o => o.EntryId).ToHashSet(StringComparer.Ordinal);
            var ids = (doc.EntryIds ?? []).Take(MaxConfigIds).Where(IsPlainId).Distinct(StringComparer.Ordinal).ToList();
            _imported = [.. ids.Where(offered.Contains)];
            ConfigStatus = Strings.Get("ConfigRead");
            ConfigSummary = Fmt.S("ConfigSummaryFormat", _imported.Count, ids.Count - _imported.Count);
        }
        ImportReviewCommand.Changed();
    }

    private static bool IsPlainId(string? id) => id is { Length: > 0 and <= MaxIdLength } && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');

    // ---- WinGet apps (read-only)

    public RelayCommand CheckNowCommand { get; }
    public RelayCommand ShowMoreAppsCommand { get; }
    public bool WinGetBusy { get => _winGetBusy; private set { if (Set(ref _winGetBusy, value)) CheckNowCommand.Changed(); } }
    public string WinGetText { get; private set; } = "";
    public IReadOnlyList<WinGetRowModel> WinGetRows { get; private set; } = [];
    public bool HasWinGetRows => WinGetRows.Count > 0;
    public bool CanShowMoreApps => _winGet.Apps.Count > _appsVisible;
    public string AppsShownText => _winGet.Apps.Count > AppsPageSize ? Fmt.S("WinGetShownFormat", Math.Min(_appsVisible, _winGet.Apps.Count), _winGet.Apps.Count) : "";
    public bool HasAppsShownText => AppsShownText.Length > 0;

    public async Task CheckNowAsync()
    {
        if (WinGetBusy) return;
        _winGetCts?.Dispose();
        var cts = _winGetCts = new CancellationTokenSource();
        WinGetBusy = true;
        _winGetAsked = true;
        try { _winGet = await Services.Data.RefreshWinGetAsync(cts.Token); }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or Win32Exception or UnauthorizedAccessException) { _winGet = new WinGetModel([], WinGetStatus.Failed); }
        finally { WinGetBusy = false; }
        _appsVisible = AppsPageSize;
        BuildWinGet();
    }

    private void BuildWinGet()
    {
        var updates = _winGet.Apps.Count(a => a.AvailableVersion is not null);
        WinGetText = _winGet.Status switch
        {
            WinGetStatus.Ok => _winGet.Apps.Count == 0 ? Strings.Get("WinGetState_OkEmpty") : Fmt.S("WinGetSummaryFormat", _winGet.Apps.Count, updates),
            WinGetStatus.NotChecked when _winGetAsked => Strings.Get("WinGetState_NotCheckedAfterTry"),
            var other => Strings.Get("WinGetState_" + other),
        };
        WinGetRows = _winGet.Status == WinGetStatus.Ok
            ? [.. _winGet.Apps.OrderBy(a => a.AvailableVersion is null).Take(_appsVisible).Select(a => new WinGetRowModel(Fmt.Name(a.Name), a.Version, a.AvailableVersion is { } v ? Fmt.S("WinGetUpdateFormat", v) : null))]
            : [];
        foreach (var name in new[] { nameof(WinGetText), nameof(WinGetRows), nameof(HasWinGetRows), nameof(CanShowMoreApps), nameof(AppsShownText), nameof(HasAppsShownText) }) Raise(name);
        ShowMoreAppsCommand.Changed();
    }

    private void Choose(UiMode mode)
    {
        Settings.Mode = mode;
        Raise(nameof(IsSimple));
        Raise(nameof(IsAdvancedMode));
    }

    public override void Refresh()
    {
        var f = Services.Data.LoadSettingsFacts();
        WatcherLine = f.LastWatcherRunUtc is { } at
            ? Fmt.S("WatcherLastRunFormat", at.ToLocalTime().ToString("g", CultureInfo.CurrentCulture), Strings.Get("RunHealth_" + f.LastRun))
            : Strings.Get(f.DatabaseFound ? "WatcherNoRun" : "WatcherNoDatabase");
        CatalogLine = Strings.Get(f.CatalogStatusKey);
        Facts = IsAdvanced ? [Fmt.S("FactSourceFormat", DataSourceLine), Fmt.S("FactEngineFormat", EngineLine), Fmt.S("FactProtocolFormat", IpcLimits.ProtocolVersion), Fmt.S("FactFormulaFormat", HealthScoreModel.Version)] : [];
        Raise(nameof(WatcherLine)); Raise(nameof(CatalogLine)); Raise(nameof(Facts)); Raise(nameof(DataSourceLine)); Raise(nameof(EngineLine));
        if (!WinGetBusy) { _winGet = Services.Data.LoadWinGet(); BuildWinGet(); }
        RaiseOptIn();
        if (ApplyOptInAvailable) _ = ReadEngineModeAsync();
        if (!UpdatesConfigured && string.IsNullOrEmpty(UpdateStatus))
            UpdateStatus = Strings.Get("UpdatesNotConfigured");
    }
}
