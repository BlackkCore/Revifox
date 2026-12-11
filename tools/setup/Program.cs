using System.Diagnostics;
using System.Security.Cryptography;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Updater;
using Revifox.Windows.Security;

namespace Revifox.Setup;

/// <summary>
/// The window around the release's own verifier. It copies the carried files into a new administrator-only folder, runs the verifier there, and adds the
/// shortcuts and the Installed apps entry. The signature chain, floors, revocations and recovery rules are all the verifier's.
/// </summary>
internal static class Program
{
    private const string Repository = "https://github.com/BlackkCore/Revifox";
    private const int Ok = 1, Cancel = 2, Launch = 100;

    private static readonly string Install = AppPaths.DefaultInstallRoot;
    private static readonly string KeptFolder = Install + ".Uninstall";
    private static readonly string Kept = Path.Combine(KeptFolder, "Revifox-Uninstall.exe");
    private static readonly string StartLink = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Revifox.lnk");
    private static readonly string DesktopLink = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "Revifox.lnk");
    private static bool _persian;

    private static string T(string english, string persian) => _persian ? persian : english;

    [STAThread]
    private static int Main(string[] args)
    {
        if (!Native.SetDefaultDllDirectories(0x800)) return 1;
        _persian = (Native.GetUserDefaultUILanguage() & 0x3ff) == 0x29;
        try
        {
            // Held for the whole run: what is read is the program that is running.
            using var image = new FileStream(Environment.ProcessPath!, FileMode.Open, FileAccess.Read, FileShare.Read);
            var parts = Package.Read(image);
            if (args is ["--uninstall"] || args is [] && parts is null) return Uninstall();
            var unknown = args.Except(["--helper", "--recover"]).Any();
            if (unknown || parts is null)
                return Fail(T("Setup did not start.", "نصب شروع نشد."), "Options: --helper, --recover, --uninstall");
            // The verifier's own words for the action and the profile.
            return Setup(image, parts, args.Contains("--recover") ? "recover" : "install", args.Contains("--helper") ? "helper" : "full");
        }
        catch (Exception e) { return Fail(T("Setup did not start.", "نصب شروع نشد."), e.Message); }
    }

    private static int Setup(FileStream image, (long Offset, long Length)[] parts, string verb, string profile)
    {
        var release = new MemoryStream();
        Package.Copy(image, parts[2], release);
        var version = Package.PayloadValue(release.ToArray(), "version");
        var full = profile == "full";
        var (button, desktop) = Native.Show(_persian, T("Revifox Setup", "نصب Revifox"),
            T($"Install Revifox {version}", $"نصب Revifox {version}"),
            T($"Revifox will be installed in {Install}.", $"برنامه در این پوشه نصب می‌شود: {Install}"),
            Native.Shield, [(Ok, T("Install", "نصب")), (Cancel, T("Cancel", "انصراف"))],
            full ? T("Create a desktop shortcut", "ساخت میانبر روی دسکتاپ") : null);
        if (button != Ok) return 2;

        var work = Task.Run(() => Apply(image, parts, verb, profile, version, desktop));
        Progress(T("Installing…", "در حال نصب…"), work);
        if (work.Exception?.InnerException is { } problem)
            return Fail(T("Revifox was not installed.", "Revifox نصب نشد."), problem.Message + "\n\n" + T(
                $"Check your internet connection, or download the newest setup from {Repository}/releases and run it.",
                $"اتصال اینترنت را بررسی کنید، یا تازه‌ترین فایل نصب را از {Repository}/releases دانلود و اجرا کنید."));

        (int, string)[] done = full ? [(Launch, T("Open Revifox", "اجرای Revifox")), (Cancel, T("Close", "بستن"))] : [(Cancel, T("Close", "بستن"))];
        var (next, _) = Native.Show(_persian, T("Revifox Setup", "نصب Revifox"), T("Revifox is installed.", "Revifox نصب شد."), "", Native.Information, done);
        // Through Explorer, so the app starts without this program's administrator rights.
        if (next == Launch)
            Process.Start(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), $"\"{Path.Combine(Install, AppPaths.AppExeName)}\"");
        return 0;
    }

    private static void Progress(string heading, Task work) =>
        Native.Show(_persian, "Revifox", heading, T("If Revifox is open, close it.", "اگر Revifox باز است، آن را ببندید."), Native.Information, [], work: work);

    private static int Fail(string heading, string reason)
    {
        Native.Show(_persian, "Revifox", heading, reason, Native.Error, [(Cancel, T("Close", "بستن"))]);
        return 1;
    }

    private static void Apply(FileStream image, (long Offset, long Length)[] parts, string verb, string profile, string version, bool desktop)
    {
        using var staging = new Staging();
        var files = new string[parts.Length];
        for (var i = 0; i < parts.Length; i++)
        {
            files[i] = Path.Combine(i == 0 ? staging.Verifier : staging.Bundle, Package.Names[i]);
            if (i == 1) continue;   // the checkpoint is chosen below
            using var output = staging.Storage.Create(files[i]);
            if (Package.Names[i] == ProtectedNativeInstall.PayloadFileName) Package.Expand(image, parts[i], output);
            else Package.Copy(image, parts[i], output);
        }
        var carried = new MemoryStream();
        Package.Copy(image, parts[1], carried);
        var checkpoint = Package.Newest(carried.ToArray(), LatestCheckpoint());
        using (var output = staging.Storage.Create(files[1])) output.Write(checkpoint);

        Verifier(files[0], verb, profile, staging.Bundle, Convert.ToHexStringLower(SHA256.HashData(checkpoint)));
        Register(image, parts[0].Offset, profile, version, desktop);
    }

    // The download is transport only: the verifier authenticates the checkpoint against its compiled root and this PC's floors.
    private static byte[]? LatestCheckpoint()
    {
#if REVIFOX_SETUP_ONLINE
        try
        {
            using var transport = new HttpGitHubReleaseTransport();
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            return transport.DownloadBytesAsync(new Uri(Repository + "/releases/latest/download/checkpoint-x64.json"),
                TrustEnvelopeCodec.MaxEnvelopeBytes, limit.Token).GetAwaiter().GetResult();
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or InvalidOperationException or IOException or InvalidDataException) { return null; }
#else
        return null;
#endif
    }

    private static void Verifier(string image, params string[] arguments)
    {
        var start = new ProcessStartInfo(image)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(image)!,
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        PreMainActivationGuard.SanitizeChildEnvironment(start);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("The installer could not start.");
        var errors = process.StandardError.ReadToEndAsync();
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0)
            throw new InvalidOperationException(errors.GetAwaiter().GetResult().Trim() is { Length: > 0 } reason ? reason : output.Trim());
    }

    private static void Register(FileStream image, long length, string profile, string version, bool desktop)
    {
        var storage = new NativeInstallStorage(true);
        storage.DirectoryAt(KeptFolder, AclProfile.InstallDirectory);
        var program = new byte[length];
        image.Position = 0;
        image.ReadExactly(program);
        storage.AtomicWrite(Kept, program, readableByUsers: true);

        var app = Path.Combine(Install, AppPaths.AppExeName);
        var full = profile == "full";
        using (var key = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(ProtectedNativeInstall.InstalledAppKey))
        {
            key.SetValue("DisplayName", "Revifox");
            key.SetValue("DisplayVersion", version);
            key.SetValue("Publisher", "BlackCore");
            key.SetValue("InstallLocation", Install);
            key.SetValue("DisplayIcon", full ? app : Kept);
            key.SetValue("UninstallString", $"\"{Kept}\" --uninstall");
            key.SetValue("URLInfoAbout", Repository);
            key.SetValue("EstimatedSize", (int)(Directory.EnumerateFiles(Install, "*", SearchOption.AllDirectories).Sum(f => new FileInfo(f).Length) / 1024));
            key.SetValue("NoModify", 1);
            key.SetValue("NoRepair", 1);
        }
        if (!full) { File.Delete(StartLink); File.Delete(DesktopLink); return; }
        Native.CreateShortcut(StartLink, app);
        if (desktop) Native.CreateShortcut(DesktopLink, app);
    }

    private static int Uninstall()
    {
        var (button, _) = Native.Show(_persian, T("Revifox Setup", "حذف Revifox"), T("Uninstall Revifox?", "Revifox حذف شود؟"),
            T($"Your history and recovery records stay in {AppPaths.DefaultProgramDataRoot}.",
                $"سابقه و داده‌های بازیابی در این پوشه می‌مانند: {AppPaths.DefaultProgramDataRoot}"),
            Native.Shield, [(Ok, T("Uninstall", "حذف")), (Cancel, T("Cancel", "انصراف"))]);
        if (button != Ok) return 2;
        var work = Task.Run(Remove);
        Progress(T("Uninstalling…", "در حال حذف…"), work);
        if (work.Exception?.InnerException is { } problem)
            return Fail(T("Revifox was not uninstalled.", "Revifox حذف نشد."), problem.Message + "\n\n" + T(
                "If Revifox changed settings on this PC, open it, choose Revert all changes, then uninstall again.",
                "اگر Revifox تنظیماتی را تغییر داده است، آن را باز کنید، «بازگردانی همهٔ تغییرات» را بزنید و دوباره حذف کنید."));
        Native.Show(_persian, "Revifox", T("Revifox is uninstalled.", "Revifox حذف شد."), "", Native.Information, [(Cancel, T("Close", "بستن"))]);
        RemoveKeptCopy();   // last: the dialog keeps this program running
        return 0;
    }

    private static void Remove()
    {
        // The verifier an earlier install or update kept: administrator-only, run from a fresh folder like any other.
        var kept = Path.Combine(AppPaths.DefaultEngineDataDirectory, ProtectedNativeInstall.UpdaterFolder, Package.Names[0]);
        if (!File.Exists(kept)) throw new InvalidOperationException("The installation is incomplete. Run the setup again, then uninstall.");
        using (var staging = new Staging())
        {
            var verifier = Path.Combine(staging.Verifier, Package.Names[0]);
            using (var from = staging.Storage.Read(kept, TrustEnvelopeCodec.MaxArtifactBytes))
            using (var to = staging.Storage.Create(verifier))
                from.CopyTo(to);
            Verifier(verifier, "remove");
        }
        File.Delete(StartLink);
        File.Delete(DesktopLink);
        Microsoft.Win32.Registry.LocalMachine.DeleteSubKeyTree(ProtectedNativeInstall.InstalledAppKey, throwOnMissingSubKey: false);
    }

    // Never a delete scheduled for the next restart: Windows lists it as a pending restart, and Revifox then refuses every change until one happens.
    private static void RemoveKeptCopy()
    {
        try
        {
            if (!Directory.Exists(KeptFolder)) return;
            foreach (var left in Directory.EnumerateFiles(KeptFolder, "*.old")) File.Delete(left);   // 1.1.0 renamed itself to these
            if (!Kept.Equals(Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(Kept);
                Directory.Delete(KeptFolder);
                return;
            }
            // A running program cannot delete itself, so cmd retries once a second until this one has ended.
            var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
            var start = new ProcessStartInfo(Path.Combine(system, "cmd.exe"))
            {
                Arguments = $"/d /s /c \"for /l %i in (1,1,30) do if exist \"{Kept}\" (ping -n 2 127.0.0.1 >nul & del /f /q \"{Kept}\") else (rmdir \"{KeptFolder}\" & exit)\"",
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = system,
            };
            PreMainActivationGuard.SanitizeChildEnvironment(start);
            using var cleanup = Process.Start(start);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception) { }   // a leftover file only
    }

    /// <summary>A folder only administrators can write, new for every run and removed when it ends: the same rules the verifier checks.</summary>
    private sealed class Staging : IDisposable
    {
        private readonly string _root = Install + ".Bootstrap-" + Guid.NewGuid().ToString("N");

        public Staging()
        {
            foreach (var folder in new[] { _root, Verifier, Bundle }) Storage.DirectoryAt(folder, AclProfile.AdminOnlyEngine);
        }

        public NativeInstallStorage Storage { get; } = new(true);
        public string Verifier => Path.Combine(_root, "verifier");
        public string Bundle => Path.Combine(_root, "bundle");

        public void Dispose()
        {
            try { Directory.Delete(_root, recursive: true); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }   // left behind, never used again
        }
    }
}
