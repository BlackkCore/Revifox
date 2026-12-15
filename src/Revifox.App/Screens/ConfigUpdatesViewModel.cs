using Revifox.Core;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Windows.Input;
using Microsoft.Win32;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Engine.Windows.V1;
using Revifox.WinGet;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed class FeatureRowItem : Observable
{
    private bool? _isEnabled;
    private string _availabilityNote;

    public FeatureRowItem(WindowsFeatureItem item)
    {
        FeatureId = item.FeatureId;
        DisplayName = item.DisplayName;
        Description = item.Description;
        IsSupported = item.IsSupportedOnEdition;
        _isEnabled = item.IsEnabled;
        _availabilityNote = item.AvailabilityNote;
    }

    public string FeatureId { get; }
    public string DisplayName { get; }
    public string Description { get; }
    public bool IsSupported { get; }
    public bool? IsEnabled { get => _isEnabled; set { if (Set(ref _isEnabled, value)) Raise(nameof(ActionLabel)); } }
    public string AvailabilityNote { get => _availabilityNote; set => Set(ref _availabilityNote, value); }
    public string ActionLabel => IsEnabled == true ? Strings.Get("ConfigFeatureDisable") : Strings.Get("ConfigFeatureEnable");
    public string AccessibleActionName => $"{ActionLabel} {DisplayName}";
    public override string ToString() => DisplayName;
}

public sealed record RestorePointRow(uint SequenceNumber, string Description, string CreatedLabel, string TypeLabel)
{
    public string DeleteAccessibleName => $"{Strings.Get("ConfigDeleteRpBtn")} #{SequenceNumber} {Description}";
    public override string ToString() => Description;
}

/// <summary>
/// Tab 4 — Config &amp; Updates:
/// Windows Features, Windows Repairs, 3 Reversible Windows Update Profiles,
/// Quick Windows Panels, Configuration Export/Import, and Restore Point Management.
/// </summary>
public sealed class ConfigUpdatesViewModel : ScreenViewModel
{
    private bool _loadedOnce;
    private bool _isBusy;
    private string _statusMessage = "";
    private WindowsUpdateDetectedState _detectedUpdateState = WindowsUpdateDetectedState.CustomMixed;
    private string _newRestorePointName = "Revifox Restore Point";

    public ConfigUpdatesViewModel(AppServices services) : base(services)
    {
        ToggleFeatureCommand = new RelayCommand(p => { if (p is FeatureRowItem f) _ = ToggleFeatureAsync(f); }, _ => !IsBusy);
        RunRepairCommand = new RelayCommand(p => { if (p is string id) _ = RunRepairAsync(id); }, _ => !IsBusy);
        ApplyUpdateProfileCommand = new RelayCommand(p => { if (p is string prof && Enum.TryParse<WindowsUpdateProfileId>(prof, out var id)) _ = ApplyUpdateProfileAsync(id); }, _ => !IsBusy);
        LaunchPanelCommand = new RelayCommand(p => { if (p is string id) LaunchPanel(id); });
        ExportConfigCommand = new RelayCommand(_ => ExportConfig(), _ => !IsBusy);
        ImportConfigCommand = new RelayCommand(_ => _ = ImportConfigAsync(), _ => !IsBusy);
        CreateRestorePointCommand = new RelayCommand(_ => _ = CreateRestorePointAsync(), _ => !IsBusy);
        DeleteRestorePointCommand = new RelayCommand(p => { if (p is RestorePointRow r) _ = DeleteRestorePointAsync(r); }, _ => !IsBusy);
        RefreshAllCommand = new RelayCommand(_ => _ = LoadAllAsync(), _ => !IsBusy);
    }

    public override string Key => "config";
    public override string Title => Strings.Get("NavConfigUpdates");
    public override SymbolRegular Symbol => SymbolRegular.Wrench24;

    public ObservableCollection<FeatureRowItem> Features { get; } = [];
    public ObservableCollection<RestorePointRow> RestorePoints { get; } = [];
    public IReadOnlyList<QuickPanelItem> QuickPanels => ConfigUpdatesEngine.QuickPanels;

    public ICommand ToggleFeatureCommand { get; }
    public ICommand RunRepairCommand { get; }
    public ICommand ApplyUpdateProfileCommand { get; }
    public ICommand LaunchPanelCommand { get; }
    public ICommand ExportConfigCommand { get; }
    public ICommand ImportConfigCommand { get; }
    public ICommand CreateRestorePointCommand { get; }
    public ICommand DeleteRestorePointCommand { get; }
    public ICommand RefreshAllCommand { get; }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (Set(ref _isBusy, value))
            {
                ((RelayCommand)ToggleFeatureCommand).Changed();
                ((RelayCommand)RunRepairCommand).Changed();
                ((RelayCommand)ApplyUpdateProfileCommand).Changed();
                ((RelayCommand)ExportConfigCommand).Changed();
                ((RelayCommand)ImportConfigCommand).Changed();
                ((RelayCommand)CreateRestorePointCommand).Changed();
                ((RelayCommand)DeleteRestorePointCommand).Changed();
                ((RelayCommand)RefreshAllCommand).Changed();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set { if (Set(ref _statusMessage, value)) Raise(nameof(HasStatusMessage)); }
    }
    public bool HasStatusMessage => !string.IsNullOrWhiteSpace(StatusMessage);

    public WindowsUpdateDetectedState DetectedUpdateState => _detectedUpdateState;
    public bool IsDefaultProfileActive => _detectedUpdateState == WindowsUpdateDetectedState.WindowsDefault;
    public bool IsRecommendedProfileActive => _detectedUpdateState == WindowsUpdateDetectedState.RecommendedStable;
    public bool IsDisableUpdatesActive => _detectedUpdateState == WindowsUpdateDetectedState.DisableUpdates;
    public bool IsCustomMixedProfileActive => _detectedUpdateState == WindowsUpdateDetectedState.CustomMixed;

    public string ActiveUpdateProfileBanner => _detectedUpdateState switch
    {
        WindowsUpdateDetectedState.WindowsDefault => Strings.Get("ConfigProfileStatusDefault"),
        WindowsUpdateDetectedState.RecommendedStable => Strings.Get("ConfigProfileStatusRecommended"),
        WindowsUpdateDetectedState.DisableUpdates => Strings.Get("ConfigProfileStatusDisable"),
        _ => Strings.Get("ConfigProfileStatusCustomMixed"),
    };

    public string NewRestorePointName { get => _newRestorePointName; set => Set(ref _newRestorePointName, value); }

    public override void Refresh()
    {
        if (!_loadedOnce)
        {
            _loadedOnce = true;
            _ = LoadAllAsync();
        }
        else
        {
            _ = ReloadFeaturesQuietAsync();
        }
    }

    // Holds IsBusy while it runs: otherwise a click that starts during the reload has its row replaced underneath it, and the reload reads half-applied state.
    private async Task ReloadFeaturesQuietAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            var feats = await Task.Run(() => Services.V1.ConfigUpdates.QueryFeatures());
            Features.Clear();
            foreach (var f in feats) Features.Add(new FeatureRowItem(f));
            await RefreshProfileIndicatorAsync();
        }
        catch { }
        finally { IsBusy = false; }
    }

    public async Task LoadAllAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            var feats = await Task.Run(() => Services.V1.ConfigUpdates.QueryFeatures());
            Features.Clear();
            foreach (var f in feats) Features.Add(new FeatureRowItem(f));

            var rps = await Task.Run(() => Services.V1.ConfigUpdates.ListRestorePoints());
            RestorePoints.Clear();
            foreach (var rp in rps)
                RestorePoints.Add(new RestorePointRow(rp.SequenceNumber, rp.Description, rp.CreatedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture), rp.TypeLabel));

            await RefreshProfileIndicatorAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task RefreshProfileIndicatorAsync()
    {
        _detectedUpdateState = await Task.Run(() => Services.V1.ConfigUpdates.DetectActiveUpdateProfileState());
        Raise(nameof(DetectedUpdateState));
        Raise(nameof(IsDefaultProfileActive));
        Raise(nameof(IsRecommendedProfileActive));
        Raise(nameof(IsDisableUpdatesActive));
        Raise(nameof(IsCustomMixedProfileActive));
        Raise(nameof(ActiveUpdateProfileBanner));
    }

    private async Task ToggleFeatureAsync(FeatureRowItem item)
    {
        if (!item.IsSupported || IsBusy) return;
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        var targetEnable = item.IsEnabled != true;
        StatusMessage = Strings.Format("ConfigFeatureWorking", item.DisplayName);
        try
        {
            var (ok, reboot, msg) = await Task.Run(() => Services.V1.ConfigUpdates.SetFeatureEnabled(item.FeatureId, targetEnable));
            if (ok)
            {
                item.IsEnabled = targetEnable;
                item.AvailabilityNote = targetEnable ? RuntimeText.T("feat.enabled", "Enabled") : RuntimeText.T("feat.disabled", "Disabled (available)");
                Services.V1.NotifyHistoryChanged();
            }
            StatusMessage = $"{item.DisplayName}: {msg}" + (reboot ? " " + Strings.Get("ScanRestartNotice") : "");
        }
        catch (Exception ex)
        {
            StatusMessage = $"{item.DisplayName}: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task RunRepairAsync(string repairId)
    {
        if (IsBusy) return;
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        StatusMessage = Strings.Format("ConfigRepairRunning", repairId.ToUpperInvariant());
        try
        {
            var (_, reboot, msg) = await Services.V1.ConfigUpdates.RunRepairAsync(
                repairId,
                repairWinGetAsync: async ct =>
                {
                    if (Services.V1.IsSimulated) return (true, "WinGet sources reset (simulated).");
                    var r = await WinGetBulkRunner.RepairSourcesAsync(ct);
                    return (r.Launched && r.ExitCode == 0, r.Launched && r.ExitCode == 0 ? RuntimeText.T("cfg.wingetRepaired", "WinGet sources repaired and updated.") : RuntimeText.T("cfg.wingetRepairExit", "WinGet repair exited with code {0}.", r.ExitCode));
                });
            Services.V1.NotifyHistoryChanged();
            StatusMessage = msg + (reboot ? " " + Strings.Get("ScanRestartNotice") : "");
            if (repairId == "restorepoint") await ReloadRestorePointsAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task ApplyUpdateProfileAsync(WindowsUpdateProfileId profile)
    {
        if (IsBusy) return;
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        try
        {
            var res = await Task.Run(() => Services.V1.ConfigUpdates.ApplyWindowsUpdateProfile(profile));
            await RefreshProfileIndicatorAsync();
            Services.V1.NotifyHistoryChanged();
            StatusMessage = res.Message;
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void LaunchPanel(string panelId)
    {
        if (Services.V1.IsSimulated)
        {
            StatusMessage = $"Opened quick panel: {panelId} (simulated).";
            return;
        }
        var ok = ConfigUpdatesEngine.LaunchQuickPanel(panelId);
        StatusMessage = ok ? Strings.Format("ConfigPanelOpened", panelId) : Strings.Get("ConfigPanelFailed");
    }

    private void ExportConfig()
    {
        var dlg = new SaveFileDialog
        {
            Title = Strings.Get("ConfigExportTitle"),
            Filter = "Revifox Config (*.json)|*.json",
            FileName = $"revifox-config-{DateTime.Now:yyyyMMdd}.json",
        };
        if (dlg.ShowDialog() != true) return;
        try
        {
            var apps = Services.V1.GetSelectedAppIds?.Invoke() ?? [];
            var json = Services.V1.ConfigUpdates.ExportConfigJson(apps);
            File.WriteAllText(dlg.FileName, json);
            StatusMessage = Strings.Format("ConfigExportedOk", Path.GetFileName(dlg.FileName));
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
        }
    }

    private async Task ImportConfigAsync()
    {
        var dlg = new OpenFileDialog
        {
            Title = Strings.Get("ConfigImportTitle"),
            Filter = "Revifox Config (*.json)|*.json",
        };
        if (dlg.ShowDialog() != true) return;

        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        try
        {
            var json = await File.ReadAllTextAsync(dlg.FileName);
            var backup = Services.V1.ConfigUpdates.ParseConfigJson(json);
            if (backup is null)
            {
                StatusMessage = Strings.Get("ConfigImportInvalid");
                return;
            }

            var applied = 0;
            await Task.Run(() =>
            {
                if (Enum.TryParse<WindowsUpdateProfileId>(backup.UpdateProfile, out var prof))
                    _ = Services.V1.ConfigUpdates.ApplyWindowsUpdateProfile(prof);

                foreach (var tweakId in backup.AppliedTweakIds)
                {
                    var def = WinUtilTweakCatalog.FindById(tweakId);
                    if (def is not null && Services.V1.Tweaks.ApplyTweak(def).Succeeded)
                        applied++;
                }
            });

            await RefreshProfileIndicatorAsync();
            Services.V1.NotifyHistoryChanged();
            StatusMessage = Strings.Format("ConfigImportedOk", applied, backup.UpdateProfile, backup.SelectedAppIds.Count);
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task CreateRestorePointAsync()
    {
        if (IsBusy) return;
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        try
        {
            var desc = string.IsNullOrWhiteSpace(NewRestorePointName) ? "Revifox Restore Point" : NewRestorePointName.Trim();
            var res = await Task.Run(() => Services.V1.ConfigUpdates.CreateRestorePoint(desc, enableProtectionIfOff: true));
            StatusMessage = res.Explanation;
            await ReloadRestorePointsAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task DeleteRestorePointAsync(RestorePointRow row)
    {
        if (IsBusy) return;
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        try
        {
            var ok = await Task.Run(() => Services.V1.ConfigUpdates.DeleteRestorePoint(row.SequenceNumber));
            StatusMessage = ok
                ? Strings.Format("ConfigRestorePointDeleted", row.SequenceNumber)
                : Strings.Get("ConfigRestorePointDeleteFailed");
            await ReloadRestorePointsAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task ReloadRestorePointsAsync()
    {
        var rps = await Task.Run(() => Services.V1.ConfigUpdates.ListRestorePoints());
        RestorePoints.Clear();
        foreach (var rp in rps)
            RestorePoints.Add(new RestorePointRow(rp.SequenceNumber, rp.Description, rp.CreatedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture), rp.TypeLabel));
    }
}
