using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Quarantine;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.App.Tests.Shell;
using Revifox.Quarantine;

namespace Revifox.App.Tests.Quarantine;

/// <summary>
/// Focused end-to-end tests for non-elevated user-file quarantine wired through <c>Revifox.App</c> (spec §7, §9, §17, T14):
/// accounting ("freed now" vs "when quarantine clears"), safe restore (refusing overwrite by default),
/// explicit "this can't be undone" confirmation for "Delete permanently now", 7-day expiry purge,
/// and fail-closed manifest tamper / legacy manifest.json preservation.
/// </summary>
public sealed class UserQuarantineUiTests
{
    private const string Root = @"C:\Users\Demo\AppData\Local\Revifox\Quarantine";
    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

    private static (FakeFileSystem Fs, QuarantineStore Store, ChangesViewModel Vm, Action<TimeSpan> Advance) CreateUi(
        Func<string?>? chooseFile = null, Func<string, bool>? confirmMove = null)
    {
        var now = T0;
        var seq = 0;
        var fs = new FakeFileSystem().SetFreeBytes("C:", 100L * 1024 * 1024);
        var store = new QuarantineStore(fs, Root, TimeSpan.FromDays(7), 1024, () => now, () => $"uiq-{++seq:D4}");
        var service = new StoreBackedUserQuarantineService(store, isSimulated: true);
        var services = new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), FixtureEngine.Create(false), service);
        var vm = new ChangesViewModel(services, chooseFile, confirmMove);
        return (fs, store, vm, delta => now += delta);
    }

    [Fact]
    public void Moving_file_to_quarantine_separates_freed_now_from_after_quarantine_and_restores_without_overwrite()
    {
        var userFile = @"C:\Users\Demo\Downloads\old-archive.zip";
        var (fs, _, vm, _) = CreateUi(() => userFile, path => path == userFile);
        var payload = new byte[4096];
        Array.Fill(payload, (byte)0x5A);
        fs.AddFile(userFile, payload);

        WpfHost.Invoke(() =>
        {
            DesignTheme.Install(ThemeVariant.Light);
            ScreenResources.Install();
            var view = new ChangesView { DataContext = vm };
            var window = new Window { Content = view };
            try
            {
                ShellFx.Layout(window, 800, 600);
                var button = Assert.IsAssignableFrom<Button>(view.FindName("ChooseQuarantineFile"));
                Assert.Same(vm.ChooseQuarantineFileCommand, button.Command);
                Assert.True(button.IsEnabled);
                button.Command.Execute(button.CommandParameter);
            }
            finally
            {
                view.DataContext = null;
                window.Close();
            }
        });

        Assert.False(vm.QuarantineTampered);
        var row = Assert.Single(vm.QuarantineItems);
        Assert.Equal("old-archive.zip", row.FileName);
        Assert.Contains("0 B", vm.QuarantineSummary); // Freed now = 0
        Assert.Contains("4 KB", vm.QuarantineSummary); // +4 KB when quarantine clears
        Assert.False(fs.FileExistsRaw(userFile));

        // If another file appears at the original path, Restore refuses to overwrite by default.
        var replacement = Encoding.UTF8.GetBytes("newer user file");
        fs.AddFile(userFile, replacement);
        row.RestoreCommand.Execute(null);
        Assert.Equal(replacement, fs.ReadRawOrNull(userFile));
        Assert.Single(vm.QuarantineItems); // Still safely preserved in quarantine

        // Removing the conflicting file allows clean exact restoration.
        fs.RemoveFileRaw(userFile);
        vm.QuarantineItems.Single().RestoreCommand.Execute(null);
        Assert.Empty(vm.QuarantineItems);
        Assert.Equal(payload, fs.ReadRawOrNull(userFile));
    }

    [Fact]
    public void Cancelled_picker_and_declined_confirmation_preserve_source_and_manifest()
    {
        var userFile = @"C:\Users\Demo\Downloads\keep.txt";
        string? choice = null;
        var prompts = new List<string>();
        var (fs, store, vm, _) = CreateUi(() => choice, path => { prompts.Add(path); return false; });
        var content = Encoding.UTF8.GetBytes("keep this file");
        fs.AddFile(userFile, content);

        vm.ChooseQuarantineFileCommand.Execute(null);
        Assert.Empty(prompts);
        choice = userFile;
        vm.ChooseQuarantineFileCommand.Execute(null);
        Assert.Equal([userFile], prompts);
        Assert.Equal(content, fs.ReadRawOrNull(userFile));
        Assert.Equal(0, store.GetCurrentManifestGeneration());
        Assert.Empty(vm.QuarantineItems);
    }

    [Fact]
    public void Confirmed_move_reports_a_store_access_failure_and_preserves_the_file()
    {
        var userFile = @"C:\Users\Demo\Downloads\keep.txt";
        var (fs, store, vm, _) = CreateUi(() => userFile, _ => true);
        var content = Encoding.UTF8.GetBytes("keep this file");
        fs.AddFile(userFile, content).InjectIoErrorOnNext(FsOp.EnsureDirectory, "cannot create items directory");

        vm.ChooseQuarantineFileCommand.Execute(null);

        Assert.Contains("cannot create items directory", vm.QuarantineBanner?.Message);
        Assert.Empty(vm.QuarantineItems);
        Assert.Equal(0, store.GetCurrentManifestGeneration());
        Assert.Equal(content, fs.ReadRawOrNull(userFile));
    }

    [Fact]
    public void Delete_permanently_now_requires_explicit_irreversible_confirmation_before_freeing_bytes()
    {
        var userFile = @"C:\Users\Demo\Downloads\large-temp.bin";
        var (fs, _, vm, _) = CreateUi(() => userFile, _ => true);
        fs.AddFile(userFile, new byte[8192]);

        vm.ChooseQuarantineFileCommand.Execute(null);
        var row = Assert.Single(vm.QuarantineItems);

        // Before ticking explicit confirmation, command is disabled and direct invocation is refused.
        Assert.False(row.ConfirmPermanentDelete);
        Assert.False(row.DeletePermanentlyCommand.CanExecute(null));
        vm.DeleteQuarantineItemPermanently(row.Id, confirmedIrreversible: false);
        Assert.Single(vm.QuarantineItems);
        Assert.Contains("0 B", vm.QuarantineSummary);

        // Ticking explicit "this can't be undone" confirmation enables permanent deletion and credits FreedNowBytes.
        row.ConfirmPermanentDelete = true;
        Assert.True(row.DeletePermanentlyCommand.CanExecute(null));
        row.DeletePermanentlyCommand.Execute(null);

        Assert.Empty(vm.QuarantineItems);
        Assert.Contains("Freed now: 8 KB", vm.QuarantineSummary);
    }

    [Fact]
    public void Seven_day_expiry_enables_purge_expired_and_credits_freed_bytes()
    {
        var userFile = @"C:\Users\Demo\Downloads\expiring.tmp";
        var (fs, _, vm, advance) = CreateUi(() => userFile, _ => true);
        fs.AddFile(userFile, new byte[2048]);
        vm.ChooseQuarantineFileCommand.Execute(null);

        Assert.False(vm.HasExpiredQuarantine);
        Assert.False(vm.PurgeExpiredCommand.CanExecute(null));

        advance(TimeSpan.FromDays(8));
        vm.LoadQuarantine();

        Assert.True(vm.HasExpiredQuarantine);
        Assert.True(vm.PurgeExpiredCommand.CanExecute(null));
        vm.PurgeExpiredCommand.Execute(null);

        Assert.Empty(vm.QuarantineItems);
        Assert.Contains("Freed now: 2 KB", vm.QuarantineSummary);
    }

    [Fact]
    public void Tampered_or_legacy_manifest_fails_closed_in_UI_and_preserves_existing_files()
    {
        var (fs, store, vm, _) = CreateUi();
        var legacyManifest = Encoding.UTF8.GetBytes("{\"payload\":{\"schemaVersion\":1,\"permanentlyFreedBytes\":0,\"entries\":[]},\"integrityHash\":\"legacy\"}");
        var legacyItem = Root + @"\items\legacy-0001.bin";
        var legacyPayload = Encoding.UTF8.GetBytes("keep-untouched");
        fs.AddFile(store.LegacyManifestPath, legacyManifest);
        fs.AddFile(legacyItem, legacyPayload);

        vm.LoadQuarantine();

        Assert.True(vm.QuarantineTampered);
        Assert.False(vm.ChooseQuarantineFileCommand.CanExecute(null));
        Assert.Empty(vm.QuarantineItems);
        Assert.NotNull(vm.QuarantineBanner);
        Assert.Equal(legacyManifest, fs.ReadRawOrNull(store.LegacyManifestPath));
        Assert.Equal(legacyPayload, fs.ReadRawOrNull(legacyItem));
    }

    [Fact]
    public void LocalUserQuarantineService_LoadSnapshot_on_absent_directory_is_read_only_and_creates_nothing()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "revifox-app-q-absent-" + Guid.NewGuid().ToString("N"));
        try
        {
            var svc = LocalUserQuarantineService.Create(tempDir);
            var snap = svc.LoadSnapshot();

            Assert.False(svc.IsSimulated);
            Assert.False(snap.ManifestTampered);
            Assert.Equal(0, snap.ActiveItemCount);
            Assert.Equal(0, snap.FreedNowBytes);
            Assert.False(Directory.Exists(tempDir));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }
}
