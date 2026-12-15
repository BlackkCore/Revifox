using System.IO;
using System.Windows.Input;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Engine.Windows.V1;
using Revifox.Updater;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

/// <summary>Language, theme, the portable update check and About. Nothing else is shown on this screen.</summary>
public sealed class SettingsViewModel : ScreenViewModel
{
    private PortableUpdateInfo? _portableUpdateInfo;
    private string _portableUpdateStatus = "";
    private bool _portableUpdateBusy;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private bool _disposed;

    public SettingsViewModel(AppServices s) : base(s)
    {
        OpenLinkCommand = new RelayCommand(p => Services.OpenLink((string)p!), _ => Services.Data.Source != Data.DataSource.Fixture);
        CheckPortableUpdateCommand = new RelayCommand(_ => _ = CheckPortableUpdateAsync(), _ => !_portableUpdateBusy);
        DownloadPortableUpdateCommand = new RelayCommand(_ => _ = DownloadPortableUpdateAsync(), _ => !_portableUpdateBusy && HasPortableUpdate);
    }

    public override string Key => "settings";
    public override string Title => Strings.Get("NavSettings");
    public override SymbolRegular Symbol => SymbolRegular.Settings24;

    public AppSettings Settings => Services.Settings;

    public bool ThemeSystem { get => Settings.Theme == ThemeChoice.System; set { if (value) Settings.Theme = ThemeChoice.System; RaiseTheme(); } }
    public bool ThemeLight { get => Settings.Theme == ThemeChoice.Light; set { if (value) Settings.Theme = ThemeChoice.Light; RaiseTheme(); } }
    public bool ThemeDark { get => Settings.Theme == ThemeChoice.Dark; set { if (value) Settings.Theme = ThemeChoice.Dark; RaiseTheme(); } }
    private void RaiseTheme() { Raise(nameof(ThemeSystem)); Raise(nameof(ThemeLight)); Raise(nameof(ThemeDark)); }
    public bool LangEn { get => Settings.Language == "en"; set { if (value) Settings.Language = "en"; } }
    public bool LangFa { get => Settings.Language == "fa"; set { if (value) Settings.Language = "fa"; } }
    public bool AutoCheckUpdates { get => Settings.AutoCheckUpdates; set { Settings.AutoCheckUpdates = value; Raise(nameof(AutoCheckUpdates)); } }

    public string PortableVersionLine => Strings.Format("PortableVersionLine", BuildInfo.Version);

    public ICommand OpenLinkCommand { get; }
    public string Credits => Branding.Credits;
    public string TelegramUrl => Branding.TelegramUrl;
    public string CommunityWebsiteUrl => Branding.CommunityWebsiteUrl;
    public string ProductWebsiteUrl => Branding.ProductWebsiteUrl;
    public bool HasProductWebsite => Branding.ProductWebsiteUrl.Length > 0;

    public RelayCommand CheckPortableUpdateCommand { get; }
    public RelayCommand DownloadPortableUpdateCommand { get; }
    public string PortableUpdateStatus { get => _portableUpdateStatus; private set { if (Set(ref _portableUpdateStatus, value)) Raise(nameof(HasPortableUpdateStatus)); } }
    public bool HasPortableUpdateStatus => !string.IsNullOrWhiteSpace(PortableUpdateStatus);
    public bool HasPortableUpdate => _portableUpdateInfo?.UpdateAvailable == true;

    public async Task CheckPortableUpdateAsync()
    {
        if (_portableUpdateBusy) return;
        if (Services.V1.IsSimulated)
        {
            PortableUpdateStatus = Strings.Format("PortableUpdateSimulated", BuildInfo.Version);
            return;
        }
        _portableUpdateBusy = true;
        CheckPortableUpdateCommand.Changed();
        DownloadPortableUpdateCommand.Changed();
        PortableUpdateStatus = Strings.Get("PortableUpdateChecking");
        try
        {
            var ct = _lifetimeCts.Token;
            _portableUpdateInfo = await Task.Run(() => Services.V1.PortableUpdater.CheckForUpdateAsync(ct), ct);
            if (_disposed) return;
            PortableUpdateStatus = _portableUpdateInfo.StatusMessage;
            Raise(nameof(HasPortableUpdate));
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (!_disposed) PortableUpdateStatus = ex.Message;
        }
        finally
        {
            _portableUpdateBusy = false;
            CheckPortableUpdateCommand.Changed();
            DownloadPortableUpdateCommand.Changed();
        }
    }

    public async Task DownloadPortableUpdateAsync()
    {
        if (_portableUpdateBusy || _portableUpdateInfo is not { UpdateAvailable: true } info) return;
        _portableUpdateBusy = true;
        CheckPortableUpdateCommand.Changed();
        DownloadPortableUpdateCommand.Changed();
        PortableUpdateStatus = Strings.Get("PortableUpdateDownloading");
        try
        {
            var ct = _lifetimeCts.Token;
            var staging = Services.V1.IsSimulated
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Revifox", "Updates")
                : Revifox.Engine.Windows.V1.JournalLocation.PrepareUpdateStaging();
            if (staging is null) { PortableUpdateStatus = Strings.Get("PortableUpdateUnsafeFolder"); return; }
            var res = await Task.Run(() => Services.V1.PortableUpdater.DownloadAndVerifyUpdateAsync(info, staging, ct), ct);
            if (_disposed) return;
            PortableUpdateStatus = res.Message;
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (!_disposed) PortableUpdateStatus = ex.Message;
        }
        finally
        {
            _portableUpdateBusy = false;
            CheckPortableUpdateCommand.Changed();
            DownloadPortableUpdateCommand.Changed();
        }
    }

    public override void Dispose()
    {
        _disposed = true;
        _lifetimeCts.Cancel();
        _lifetimeCts.Dispose();
        base.Dispose();
    }
}
