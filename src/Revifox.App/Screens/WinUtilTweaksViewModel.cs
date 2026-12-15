using System.Collections.ObjectModel;
using System.Windows.Input;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Engine.Windows.V1;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed class TweakRowItem : Observable
{
    private bool _isSelected;
    private bool _isCurrentlyApplied;
    private bool _isToggleOn;
    private bool _suppressToggleCallback;
    private readonly Action<TweakRowItem, bool>? _onToggle;
    private readonly Action? _onSelectionChanged;

    public TweakRowItem(WinUtilTweakDefinition def, bool isPersian, Action<TweakRowItem, bool>? onToggle = null, Action? onSelectionChanged = null)
    {
        Definition = def;
        Title = isPersian ? def.TitleFa : def.TitleEn;
        Description = isPersian ? def.DescriptionFa : def.DescriptionEn;
        ReversibilityLabel = def.Reversibility switch
        {
            ActionReversibility.Reversible => Strings.Get("ReversibleLabel"),
            ActionReversibility.PartlyReversible => Strings.Get("PartlyReversibleLabel"),
            _ => Strings.Get("NotReversibleLabel"),
        };
        IsNotReversible = def.Reversibility == ActionReversibility.NotReversible;
        _onToggle = onToggle;
        _onSelectionChanged = onSelectionChanged;
    }

    public WinUtilTweakDefinition Definition { get; }
    public string Id => Definition.Id;
    public string Title { get; }
    public string Description { get; }
    public string ReversibilityLabel { get; }
    public bool IsNotReversible { get; }
    public override string ToString() => Title;

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (Set(ref _isSelected, value))
                _onSelectionChanged?.Invoke();
        }
    }
    public bool IsCurrentlyApplied { get => _isCurrentlyApplied; set => Set(ref _isCurrentlyApplied, value); }

    public bool IsToggleOn
    {
        get => _isToggleOn;
        set
        {
            if (Set(ref _isToggleOn, value) && !_suppressToggleCallback)
                _onToggle?.Invoke(this, value);
        }
    }

    public void SetToggleSilently(bool value)
    {
        _suppressToggleCallback = true;
        try { Set(ref _isToggleOn, value, nameof(IsToggleOn)); }
        finally { _suppressToggleCallback = false; }
    }
}

/// <summary>
/// Tab 2 — Tweaks:
/// Complete official WinUtil 69-tweak catalog natively implemented in Revifox's own engine,
/// plus standalone O&amp;O ShutUp10++ download, Authenticode verification, and separate launch.
/// </summary>
public sealed class WinUtilTweaksViewModel : ScreenViewModel
{
    private readonly List<TweakRowItem> _allEssential = [];
    private readonly List<TweakRowItem> _allAdvanced = [];
    private readonly List<TweakRowItem> _allToggles = [];
    private string _searchQuery = "";
    private string _selectedDns = "Default";
    private string _selectedMpo = WinUtilTweakEngine.MpoModes[0];
    private bool _suppressMpoCallback;
    private bool _isBusy;
    private string _statusMessage = "";
    private bool _hasStatusMessage;

    public WinUtilTweaksViewModel(AppServices services) : base(services)
    {
        var isFa = services.Settings.Language == "fa";

        foreach (var def in WinUtilTweakCatalog.All)
        {
            switch (def.Group)
            {
                case TweakGroup.Essential:
                    _allEssential.Add(new TweakRowItem(def, isFa, onSelectionChanged: OnSelectionChanged));
                    break;
                case TweakGroup.AdvancedCaution when def.ControlKind == TweakControlKind.Checkbox:
                    _allAdvanced.Add(new TweakRowItem(def, isFa, onSelectionChanged: OnSelectionChanged));
                    break;
                case TweakGroup.CustomizePreferences when def.ControlKind == TweakControlKind.Toggle:
                    _allToggles.Add(new TweakRowItem(def, isFa, OnPreferenceToggled));
                    break;
            }
        }

        ApplySelectedCommand = new RelayCommand(_ => _ = ApplySelectedAsync(), _ => !IsBusy);
        UndoSelectedCommand = new RelayCommand(_ => _ = UndoSelectedAsync(), _ => !IsBusy);
        ClearSelectionCommand = new RelayCommand(_ => ClearSelection(), _ => !IsBusy);
        SelectStandardPresetCommand = new RelayCommand(_ => ApplyPresetSelection(WinUtilTweakCatalog.StandardPresetIds, Strings.Get("TweaksPresetStandard")), _ => !IsBusy);
        SelectMinimalPresetCommand = new RelayCommand(_ => ApplyPresetSelection(WinUtilTweakCatalog.MinimalPresetIds, Strings.Get("TweaksPresetMinimal")), _ => !IsBusy);
        SelectAdvancedPresetCommand = new RelayCommand(_ => ApplyPresetSelection(WinUtilTweakCatalog.AdvancedPresetIds, Strings.Get("TweaksPresetAdvanced")), _ => !IsBusy);
        SelectInstalledTweaksCommand = new RelayCommand(_ => SelectInstalledTweaks(), _ => !IsBusy);
        LaunchOosuCommand = new RelayCommand(_ => _ = LaunchOosuAsync(), _ => !IsBusy);
        ApplyDnsCommand = new RelayCommand(_ => _ = ApplyDnsAsync(), _ => !IsBusy);
        EnableUltPerfCommand = new RelayCommand(_ => _ = RunPerfPlanAsync("WPFAddUltPerf"), _ => !IsBusy);
        DisableUltPerfCommand = new RelayCommand(_ => _ = RunPerfPlanAsync("WPFRemoveUltPerf"), _ => !IsBusy);

        RebuildFilteredLists();
    }

    public override string Key => "tweaks";
    public override string Title => Strings.Get("NavTweaks");
    public override SymbolRegular Symbol => SymbolRegular.Options24;

    public ObservableCollection<TweakRowItem> EssentialTweaks { get; } = [];
    public ObservableCollection<TweakRowItem> AdvancedTweaks { get; } = [];
    public ObservableCollection<TweakRowItem> CustomizeToggles { get; } = [];

    public IReadOnlyList<string> DnsPresets => WinUtilTweakEngine.DnsPresetNames;
    public IReadOnlyList<string> MpoModes => WinUtilTweakEngine.MpoModes;

    public string SearchQuery
    {
        get => _searchQuery;
        set
        {
            if (Set(ref _searchQuery, value))
                RebuildFilteredLists();
        }
    }

    public string SelectedDns { get => _selectedDns; set => Set(ref _selectedDns, value); }

    public string SelectedMpo
    {
        get => _selectedMpo;
        set
        {
            if (Set(ref _selectedMpo, value) && !_suppressMpoCallback)
                _ = ApplyMpoAsync(value);
        }
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (Set(ref _isBusy, value))
            {
                ((RelayCommand)ApplySelectedCommand).Changed();
                ((RelayCommand)UndoSelectedCommand).Changed();
                ((RelayCommand)ClearSelectionCommand).Changed();
                ((RelayCommand)SelectStandardPresetCommand).Changed();
                ((RelayCommand)SelectMinimalPresetCommand).Changed();
                ((RelayCommand)SelectAdvancedPresetCommand).Changed();
                ((RelayCommand)SelectInstalledTweaksCommand).Changed();
                ((RelayCommand)LaunchOosuCommand).Changed();
                ((RelayCommand)ApplyDnsCommand).Changed();
                ((RelayCommand)EnableUltPerfCommand).Changed();
                ((RelayCommand)DisableUltPerfCommand).Changed();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set
        {
            if (Set(ref _statusMessage, value))
                HasStatusMessage = !string.IsNullOrWhiteSpace(value);
        }
    }

    public bool HasStatusMessage { get => _hasStatusMessage; private set => Set(ref _hasStatusMessage, value); }

    public string OosuTooltip => Services.Settings.Language == "fa"
        ? WinUtilTweakCatalog.FindById("WPFOOSUbutton")?.DescriptionFa ?? ""
        : WinUtilTweakCatalog.FindById("WPFOOSUbutton")?.DescriptionEn ?? "";

    public string MpoTooltip => Services.Settings.Language == "fa"
        ? WinUtilTweakCatalog.FindById("WPFMultiplaneOverlay")?.DescriptionFa ?? ""
        : WinUtilTweakCatalog.FindById("WPFMultiplaneOverlay")?.DescriptionEn ?? "";

    public ICommand ApplySelectedCommand { get; }
    public ICommand UndoSelectedCommand { get; }
    public ICommand ClearSelectionCommand { get; }
    public ICommand SelectStandardPresetCommand { get; }
    public ICommand SelectMinimalPresetCommand { get; }
    public ICommand SelectAdvancedPresetCommand { get; }
    public ICommand SelectInstalledTweaksCommand { get; }
    public ICommand LaunchOosuCommand { get; }
    public ICommand ApplyDnsCommand { get; }
    public ICommand EnableUltPerfCommand { get; }
    public ICommand DisableUltPerfCommand { get; }

    public int SelectedCount => _allEssential.Count(i => i.IsSelected) + _allAdvanced.Count(i => i.IsSelected);
    public string SelectedCountText => Strings.Format("TweaksSelectedCountFormat", SelectedCount);

    public override void Refresh()
    {
        _ = RefreshLiveStatesAsync();
    }

    private async Task RefreshLiveStatesAsync()
    {
        try
        {
            var (ess, adv, tog, mpo) = await Task.Run(() =>
            {
                var e = _allEssential.Select(i => Services.V1.Tweaks.DetectIsApplied(i.Definition)).ToArray();
                var a = _allAdvanced.Select(i => Services.V1.Tweaks.DetectIsApplied(i.Definition)).ToArray();
                var t = _allToggles.Select(i => Services.V1.Tweaks.DetectIsApplied(i.Definition)).ToArray();
                var m = Services.V1.Tweaks.DetectCurrentMpoMode();
                return (e, a, t, m);
            });

            for (var i = 0; i < _allEssential.Count; i++) _allEssential[i].IsCurrentlyApplied = ess[i];
            for (var i = 0; i < _allAdvanced.Count; i++) _allAdvanced[i].IsCurrentlyApplied = adv[i];
            for (var i = 0; i < _allToggles.Count; i++) _allToggles[i].SetToggleSilently(tog[i]);

            _suppressMpoCallback = true;
            try { Set(ref _selectedMpo, mpo, nameof(SelectedMpo)); }
            finally { _suppressMpoCallback = false; }
        }
        catch { }
    }

    private void RebuildFilteredLists()
    {
        var q = _searchQuery.Trim();
        bool Matches(TweakRowItem item) => string.IsNullOrEmpty(q)
            || item.Title.Contains(q, StringComparison.OrdinalIgnoreCase)
            || item.Description.Contains(q, StringComparison.OrdinalIgnoreCase)
            || item.Id.Contains(q, StringComparison.OrdinalIgnoreCase);

        EssentialTweaks.Clear();
        foreach (var item in _allEssential.Where(Matches)) EssentialTweaks.Add(item);

        AdvancedTweaks.Clear();
        foreach (var item in _allAdvanced.Where(Matches)) AdvancedTweaks.Add(item);

        CustomizeToggles.Clear();
        foreach (var item in _allToggles.Where(Matches)) CustomizeToggles.Add(item);
    }

    public void ApplyPresetSelection(IReadOnlySet<string> presetIds, string presetName)
    {
        var count = 0;
        foreach (var item in _allEssential.Concat(_allAdvanced))
        {
            var match = presetIds.Contains(item.Id);
            item.IsSelected = match;
            if (match) count++;
        }
        OnSelectionChanged();
        StatusMessage = Strings.Format("TweaksPresetSelectedFormat", presetName, count);
    }

    public void SelectInstalledTweaks()
    {
        var count = 0;
        foreach (var item in _allEssential.Concat(_allAdvanced))
        {
            item.IsSelected = item.IsCurrentlyApplied;
            if (item.IsCurrentlyApplied) count++;
        }
        OnSelectionChanged();
        StatusMessage = Strings.Format("TweaksInstalledSelectedFormat", count);
    }

    private void ClearSelection()
    {
        foreach (var item in _allEssential) item.IsSelected = false;
        foreach (var item in _allAdvanced) item.IsSelected = false;
        OnSelectionChanged();
        StatusMessage = "";
    }

    private void OnSelectionChanged()
    {
        Raise(nameof(SelectedCount));
        Raise(nameof(SelectedCountText));
    }

    private async Task ApplySelectedAsync()
    {
        var chosen = _allEssential.Concat(_allAdvanced).Where(i => i.IsSelected).ToList();
        if (chosen.Count == 0)
        {
            StatusMessage = Strings.Get("TweaksNoneSelected");
            return;
        }

        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        int ok = 0, fail = 0;
        var restartNeeded = false;
        try
        {
            var states = await Task.Run(() =>
            {
                var list = new List<(TweakRowItem Item, bool Applied)>(chosen.Count);
                foreach (var item in chosen)
                {
                    var res = Services.V1.Tweaks.ApplyTweak(item.Definition);
                    if (res.Succeeded) ok++; else fail++;
                    if (res.RestartRecommended) restartNeeded = true;
                    list.Add((item, Services.V1.Tweaks.DetectIsApplied(item.Definition)));
                }
                return list;
            });
            foreach (var (item, applied) in states) item.IsCurrentlyApplied = applied;
            Services.V1.NotifyHistoryChanged();
            StatusMessage = Strings.Format("TweaksApplySummary", ok, fail)
                + (restartNeeded ? " " + Strings.Get("ScanRestartNotice") : "");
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

    private async Task UndoSelectedAsync()
    {
        var chosen = _allEssential.Concat(_allAdvanced).Where(i => i.IsSelected).ToList();
        if (chosen.Count == 0)
        {
            StatusMessage = Strings.Get("TweaksNoneSelected");
            return;
        }

        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        int restored = 0, conflicts = 0, skipped = 0, failed = 0;
        string? lastFailure = null;
        try
        {
            var states = await Task.Run(() =>
            {
                var list = new List<(TweakRowItem Item, bool Applied)>(chosen.Count);
                foreach (var item in chosen)
                {
                    var res = Services.V1.Tweaks.UndoAction($"tweak.{item.Id}");
                    if (res.Restored) restored++;
                    else if (res.ConflictDetected) conflicts++;
                    else if (res.NotReversible) skipped++;
                    else { failed++; lastFailure = res.Message; }
                    list.Add((item, Services.V1.Tweaks.DetectIsApplied(item.Definition)));
                }
                return list;
            });
            foreach (var (item, applied) in states) item.IsCurrentlyApplied = applied;
            Services.V1.NotifyHistoryChanged();
            var summary = Strings.Format("TweaksUndoSummary", restored, conflicts, skipped + failed);
            StatusMessage = failed > 0 && !string.IsNullOrWhiteSpace(lastFailure) ? $"{summary} ({lastFailure})" : summary;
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

    private async void OnPreferenceToggled(TweakRowItem item, bool newValue)
    {
        if (IsBusy)
        {
            item.SetToggleSilently(!newValue);
            return;
        }
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { item.SetToggleSilently(!newValue); StatusMessage = Strings.Get("OperationInProgress"); return; } // the switch must not show a change that never happened
        IsBusy = true;
        try
        {
            var res = await Task.Run(() => Services.V1.Tweaks.ApplyTweak(item.Definition, toggleState: newValue));
            if (!res.Succeeded)
                item.SetToggleSilently(!newValue);
            Services.V1.NotifyHistoryChanged();
            StatusMessage = $"{item.Title}: {res.Message}";
        }
        catch (Exception ex)
        {
            item.SetToggleSilently(!newValue);
            StatusMessage = $"{item.Title}: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task ApplyMpoAsync(string mode)
    {
        var def = WinUtilTweakCatalog.FindById("WPFMultiplaneOverlay");
        if (def is null || IsBusy)
        {
            await RestoreMpoSelectionAsync();
            return;
        }
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { await RestoreMpoSelectionAsync(); StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        try
        {
            var res = await Task.Run(() => Services.V1.Tweaks.ApplyTweak(def, parameter: mode));
            if (!res.Succeeded)
                await RestoreMpoSelectionAsync();
            Services.V1.NotifyHistoryChanged();
            StatusMessage = res.Message;
        }
        catch (Exception ex)
        {
            await RestoreMpoSelectionAsync();
            StatusMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task RestoreMpoSelectionAsync()
    {
        var current = await Task.Run(() => Services.V1.Tweaks.DetectCurrentMpoMode());
        _suppressMpoCallback = true;
        try { Set(ref _selectedMpo, current, nameof(SelectedMpo)); }
        finally { _suppressMpoCallback = false; }
    }

    private async Task ApplyDnsAsync()
    {
        var def = WinUtilTweakCatalog.FindById("WPFchangedns");
        if (def is null || IsBusy) return;
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        try
        {
            var res = await Task.Run(() => Services.V1.Tweaks.ApplyTweak(def, parameter: SelectedDns));
            Services.V1.NotifyHistoryChanged();
            StatusMessage = res.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task LaunchOosuAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        StatusMessage = Strings.Get("OosuDownloading");
        try
        {
            var res = await Services.V1.Oosu.DownloadVerifyAndLaunchAsync();
            StatusMessage = res.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task RunPerfPlanAsync(string tweakId)
    {
        var def = WinUtilTweakCatalog.FindById(tweakId);
        if (def is null || IsBusy) return;
        using var op = Services.V1.TryBeginOperation();
        if (op is null) { StatusMessage = Strings.Get("OperationInProgress"); return; }
        IsBusy = true;
        try
        {
            var res = await Task.Run(() => Services.V1.Tweaks.ApplyTweak(def));
            Services.V1.NotifyHistoryChanged();
            StatusMessage = res.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }
}
