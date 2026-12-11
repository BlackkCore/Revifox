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

public sealed record ProtectedRow(string Title, ICommand RemoveCommand)
{
    public string RemoveName => Strings.Get("ButtonUnprotect") + ": " + Title;
}

/// <summary>One thing the app's trust rests on, its state in a word, and what that word means here.</summary>
public sealed record TrustRow(string Name, string State, string Detail)
{
    public override string ToString() => $"{Name}: {State}";
}

public sealed class SettingsViewModel : ScreenViewModel
{
    public const int MaxConfigChars = 64 * 1024, MaxConfigIds = 200, MaxIdLength = 128;

    private IReadOnlyList<string> _imported = [];
    private string _configStatus = "", _configSummary = "";

    // GitHub Releases update state
    private bool _updateBusy, _confirmInstallUpdate;
    private string _updateStatus = "", _updateReleaseNotes = "", _updateAvailableLine = "";
    private AvailableReleaseInfo? _availableRelease;

    public SettingsViewModel(AppServices s) : base(s)
    {
        // Sample data never opens a file dialog: an export is kept in memory and import reads it back.
        if (s.Data.Source == DataSource.Fixture)
        {
            string? kept = null;
            SaveText = text => { kept = text; return true; };
            OpenText = () => kept;
        }
        ExportCommand = new RelayCommand(_ => _ = ExportAsync(), _ => ConfigAvailable);
        ImportCommand = new RelayCommand(_ => Import(), _ => ConfigAvailable);
        ImportReviewCommand = new RelayCommand(_ => { Services.PendingReview = new ReviewHandoff(_imported, [], PreTick: false); Services.Navigate("home"); }, _ => _imported.Count > 0);
        OpenLinkCommand = new RelayCommand(p => Services.OpenLink((string)p!), _ => !SampleData);
        OpenPageCommand = new RelayCommand(p => Services.Navigate((string)p!));

        CheckForUpdatesCommand = new RelayCommand(_ => _ = CheckForUpdatesAsync(), _ => !UpdateBusy && UpdatesConfigured);
        DownloadAndInstallUpdateCommand = new RelayCommand(_ => _ = DownloadAndInstallUpdateAsync(), _ => !UpdateBusy && HasAvailableUpdate && ConfirmInstallUpdate);
    }

    public ICommand OpenPageCommand { get; }
    public IReadOnlyList<ProtectedRow> Protected { get; private set; } = [];
    public bool HasProtected => Protected.Count > 0;
    public string IntentSummary { get; private set; } = "";
    public IReadOnlyList<TrustRow> Trust { get; private set; } = [];

    private void BuildPreferences(string catalogStatusKey)
    {
        var intent = Services.Settings.Optimization;
        var priorities = new (bool On, string Key)[] { (intent.PrioritizeResponsiveness, "Priority_Responsiveness"), (intent.PrioritizeGaming, "Priority_Gaming"), (intent.PrioritizeProductivity, "Priority_Productivity"), (intent.PrioritizeBattery, "Priority_Battery") }
            .Where(p => p.On).Select(p => Strings.Get(p.Key)).ToList();
        IntentSummary = Fmt.S("IntentSummaryFormat", Strings.Get("Level_" + intent.ProfileLevel), priorities.Count > 0 ? string.Join(Strings.Get("ListSeparator"), priorities) : Strings.Get("IntentNoPriorities"));
        var titles = intent.ProtectedEntryIds.Count == 0 ? [] : Services.Data.LoadReview().Options.ToDictionary(o => o.EntryId, o => o.Title);
        var startupNames = intent.ProtectedTargetRefs.Count == 0 ? [] : Services.Data.LoadStartup().Rows.Where(r => r.Selection is not null)
            .GroupBy(r => r.Selection!.Token, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First().Name, StringComparer.Ordinal);
        ProtectedRow Unprotect(string title, Func<UserIntentProfileV1, UserIntentProfileV1> without) => new(title, new RelayCommand(_ =>
        {
            Services.Settings.Optimization = without(Services.Settings.Optimization);
            BuildPreferences(catalogStatusKey);
        }));
        Protected =
        [
            .. intent.ProtectedEntryIds.Select(id => Unprotect(titles.GetValueOrDefault(id, id), i => i with { ProtectedEntryIds = [.. i.ProtectedEntryIds.Where(x => x != id)] })),
            .. intent.ProtectedTargetRefs.Select(t => Unprotect(Fmt.Name(startupNames.GetValueOrDefault(t, t)), i => i with { ProtectedTargetRefs = [.. i.ProtectedTargetRefs.Where(x => x != t)] })),
        ];
        var included = catalogStatusKey == "CatalogIncluded";
        TrustRow Row(string key, string state, string detail) => new(Strings.Get(key), Strings.Get(state), Strings.Get(detail));
        Trust =
        [
            Row("TrustCatalog", included ? "TrustState_NotVerifiedHere" : "TrustState_Unavailable", included ? "TrustCatalogIncluded" : "TrustCatalogMissing"),
            Row("TrustProduction", "TrustState_Blocked", "TrustProductionBlocked"),
            Row("TrustUpdates", UpdatesConfigured ? "TrustState_Configured" : "TrustState_Unavailable", UpdatesConfigured ? "TrustUpdatesConfigured" : SampleData ? "UpdatesSampleData" : "TrustUpdatesNotConfigured"),
        ];
        foreach (var name in new[] { nameof(IntentSummary), nameof(Protected), nameof(HasProtected), nameof(Trust) }) Raise(name);
    }

    /// <summary>Example-data run: updates and links are off, and the page says so.</summary>
    public bool SampleData => Services.Updates is FixtureAppUpdateService;
    internal AppServices Composition => Services;
    private string UpdatesOffText => Strings.Get(Services.DiagnosisOnly ? "UpdatesDiagnosisOnly" : SampleData ? "UpdatesSampleData" : "UpdatesNotConfigured");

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
        base.Dispose();
    }

    public override string Key => "settings";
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
    public string DataSourceLine => Strings.Get(Services.Data.Source == DataSource.Fixture ? "SourceFixture" : "SourceLive");
    public string EngineLine => Strings.Get(Services.DiagnosisOnly ? "Engine_DiagnosisOnly" : _engineLive == true && Services.Engine.Connection == EngineConnection.Connected ? "Engine_ConnectedLive" : "Engine_" + Services.Engine.Connection);

    // ---- Revert Everything (preview -> explicit confirmation -> live newest-first revert)

    // ---- GitHub Releases update system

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
        if (Services.DiagnosisOnly) { UpdateStatus = UpdatesOffText; return; }   // the scan-only edition never reaches an update transport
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
                    UpdateStatus = UpdatesOffText;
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
        if (Services.DiagnosisOnly) { UpdateStatus = UpdatesOffText; return; }   // no elevation, installer or helper path in the scan-only edition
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

            if (!Services.Updates.LaunchVerifiedInstaller(verified.VerifiedMsiPath, verified.ActualSha256 ?? ""))
            {
                UpdateStatus = Strings.Get("UpdatesInstallerLaunchFailed");
                return;
            }
            UpdateStatus = Fmt.S("UpdatesInstallerLaunchedFormat", rel.Version.ToString());
            Services.CloseForUpdate();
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
        BuildPreferences(f.CatalogStatusKey);
        Facts = IsAdvanced ? [Fmt.S("FactSourceFormat", DataSourceLine), Fmt.S("FactEngineFormat", EngineLine), Fmt.S("FactProtocolFormat", IpcLimits.ProtocolVersion)] : [];
        Raise(nameof(WatcherLine)); Raise(nameof(Facts)); Raise(nameof(DataSourceLine)); Raise(nameof(EngineLine));
        RaiseOptIn();
        if (ApplyOptInAvailable) _ = ReadEngineModeAsync();
        if (!UpdatesConfigured && string.IsNullOrEmpty(UpdateStatus))
            UpdateStatus = UpdatesOffText;
    }
}
