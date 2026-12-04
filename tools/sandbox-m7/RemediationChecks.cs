using System.Diagnostics;
using System.IO.Pipes;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Windows;
using Revifox.Ipc.Client;
using Revifox.Updater;
using Revifox.Windows.Security;
using Uia = System.Windows.Automation;

namespace Revifox.M7SandboxLab;

/// <summary>Checks for the post-review fixes (N1-N4, N6, N9). Everything runs against the delivered, production-signed files.</summary>
internal static partial class Program
{
    private const string StuckEntryId = "disable-downloaded-maps-service";
    private const string PerUserEntryId = "disable-transparency-effects";
    private const string EnKeep = "Keep the current setting";            // ConflictKeep
    private const string EnRetry = "Try again";                          // ButtonRetry
    private const string FaRetry = "تلاش دوباره";
    private const string FaKeep = "تنظیم فعلی بماند";
    private const string EnOtherAccount = "Windows was approved with a different administrator account"; // ReviewOtherAccountReason

    private static int CurrentSession => Process.GetCurrentProcess().SessionId;

    // ------------------------------------------------------------ N1: a change left half-done (administrator phase)

    private static void SeedStuckChange()
    {
        var admin = new AdminDataDirectory(AppPaths.DefaultEngineDataDirectory, enforceAdminAcl: true);
        var op = new SetServiceStartType { Service = new EngineTargetId("MapsBroker"), StartType = ServiceStartType.Disabled };
        var live = new WindowsSystemAdapter().Detect(op);
        var original = live.Value == "start:Automatic" ? "start:AutomaticDelayed" : "start:Automatic";
        using var journal = admin.OpenAuthenticatedJournal();
        var row = journal.Plan("stuck-batch", 0, StuckEntryId, 0, op, Reversibility.Reversible, []);
        journal.RecordOriginal(row.ChangeId, new StateSnapshot(OperationKind.SetServiceStartType, "MapsBroker", original, live.Fingerprint));
        journal.Transition(row.ChangeId, ChangeState.Applying);
        WriteLine($"  seeded an interrupted change for MapsBroker (live={live.Value}, recorded original={original})");
    }

    // ------------------------------------------------------------ production engine refuses unsigned callers

    /// <summary>Refused = connected, then closed without an answer. NoReply (busy pipe, timeout) says nothing about authentication.</summary>
    private enum EngineReply { Answered, Refused, NoReply }

    /// <summary>Connects to a pipe as this (unsigned) process and says hello.</summary>
    private static async Task<EngineReply> ProbeEngineAsync(string pipeName)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var connected = false;
        try
        {
            using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(5000, cts.Token);
            connected = true;
            using var ipc = await IpcClientSession.ConnectAsync(pipe, cts.Token);
            _ = await ipc.GetStatusAsync(null, cts.Token);
            return EngineReply.Answered;
        }
        catch (Exception e)
        {
            var reply = connected && !cts.IsCancellationRequested ? EngineReply.Refused : EngineReply.NoReply;
            WriteLine($"  unsigned client: {reply} ({e.GetType().Name})");
            return reply;
        }
    }

    private static void CheckUnsignedCallersRefused(string root)
    {
        var hostExe = Path.Combine(root, AppPaths.EngineHostExeName);
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var inside = Path.Combine(root, "labcaller");
        Directory.CreateDirectory(inside);
        foreach (var f in Directory.GetFiles(AppContext.BaseDirectory)) File.Copy(f, Path.Combine(inside, Path.GetFileName(f)), overwrite: true);
        try
        {
            foreach (var (name, verdict) in new[] { ("OutsideInstallFolder", "UntrustedLocation"), ("UnsignedInsideInstallFolder", "BadSignature") })
            {
                var pipeName = "Revifox.Engine." + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
                using var engine = Process.Start(new ProcessStartInfo(hostExe, $"--ipc-session --pipe {pipeName} --user-sid {me} --session-id {CurrentSession} --idle-timeout-seconds 15")
                {
                    UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                })!;
                var stderr = engine.StandardError.ReadToEndAsync();
                var listening = false;
                while (engine.StandardOutput.ReadLine() is { } line)
                    if (line.StartsWith("ipc-listening:", StringComparison.Ordinal)) { listening = true; break; }
                var reply = EngineReply.NoReply;
                if (listening && name == "OutsideInstallFolder") reply = ProbeEngineAsync(pipeName).GetAwaiter().GetResult();
                else if (listening)
                {
                    var exit = RunExe(Path.Combine(inside, "Revifox.M7SandboxLab.exe"), ["--unsigned-ipc-probe", pipeName], 60_000).ExitCode;
                    reply = exit is >= 0 and <= 2 ? (EngineReply)exit : EngineReply.NoReply;
                }
                _ = engine.StandardOutput.ReadToEndAsync();
                if (!engine.WaitForExit(60_000)) engine.Kill(entireProcessTree: true);
                var log = stderr.GetAwaiter().GetResult();
                Record("Ipc_ProductionEngineRefuses_" + name, listening && reply == EngineReply.Refused && log.Contains("ipc-rejected: " + verdict, StringComparison.Ordinal),
                    $"listening={listening}, client={reply}, engine='{log.Trim()}'");
            }
        }
        finally { try { Directory.Delete(inside, recursive: true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { WriteLine("  labcaller folder not removed: " + e.Message); } }
    }

    // ------------------------------------------------------------ N2: export folder

    private static void CheckExportFolder(string name, string entryId)
    {
        var dir = AppPaths.DefaultExportDirectory;
        var acl = DirectoryAclGuard.VerifyDirectorySecurity(dir, AclProfile.ExportReadOnly);
        var owned = DirectoryAclGuard.IsOwnedByAdministrators(dir) && DirectoryAclGuard.IsOwnedByAdministrators(Path.GetDirectoryName(dir)!);
        var file = AppPaths.DefaultAppliedChangesPath;
        var holds = File.Exists(file) && File.ReadAllText(file).Contains(entryId, StringComparison.Ordinal);
        var legacy = File.Exists(Path.Combine(AppPaths.DefaultMeasurementsDirectory, AppPaths.AppliedChangesFileName));
        Record(name, acl.IsCompliant && owned && holds && !legacy,
            $"aclCompliant={acl.IsCompliant} ({string.Join("; ", acl.Violations)}), adminOwned={owned}, holds {entryId}={holds}, fileInOldFolder={legacy}");
    }

    // ------------------------------------------------------------ themes and languages, with an unresolved row on screen

    private static Uia.AutomationElement? OpenChanges(Uia.AutomationElement window, string retry, string keep, string prefix)
    {
        if (!Navigate(window, "changes", prefix + "_NavigateChanges")) return null;
        // A new session has no engine yet: "Try again" is the explicit action that launches it.
        if (WaitFor(() => ButtonNamed(window, retry), 10_000) is { } again) Invoke(again);
        // The half-done row's own "keep" button: its name starts with the label and ends with the fix's title.
        return WaitFor(() => KeepButton(window, keep), PlanTimeoutMs);
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")] private static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int w, int h, uint flags);
    [System.Runtime.InteropServices.DllImport("gdi32.dll")] private static extern uint GetPixel(IntPtr hDc, int x, int y);

    private static void BringToFront(Uia.AutomationElement window) =>
        SetWindowPos(window.Current.NativeWindowHandle, -1 /* topmost */, 0, 0, 0, 0, 0x0001 | 0x0002 /* keep size and position */);

    /// <summary>Average of a 20 x 20 grid of screen pixels inside the rectangle, 0 (black) to 255 (white).</summary>
    private static int Brightness(System.Windows.Rect area)
    {
        var screen = GetDC(IntPtr.Zero);
        try
        {
            var total = 0L;
            for (var i = 0; i < 20; i++)
                for (var j = 0; j < 20; j++)
                {
                    var c = GetPixel(screen, (int)(area.Left + area.Width * (i + 0.5) / 20), (int)(area.Top + area.Height * (j + 0.5) / 20));
                    total += ((c & 0xFF) + ((c >> 8) & 0xFF) + ((c >> 16) & 0xFF)) / 3;
                }
            return (int)(total / 400);
        }
        finally { _ = ReleaseDC(IntPtr.Zero, screen); }
    }

    private static Uia.AutomationElement? KeepButton(Uia.AutomationElement window, string keep) =>
        FindAll(window, Uia.ControlType.Button).FirstOrDefault(b => b.Current.IsEnabled && b.Current.Name.StartsWith(keep + ": ", StringComparison.Ordinal));

    private static void CheckThemesAndLanguages(string appExe)
    {
        var settingsPath = Path.Combine(AppPaths.DefaultUserStateDirectory, "settings.json");
        var saved = File.Exists(settingsPath) ? File.ReadAllText(settingsPath) : null;
        foreach (var (language, theme) in new[] { ("en", "Light"), ("en", "Dark"), ("fa", "Light"), ("fa", "Dark") })
        {
            Directory.CreateDirectory(AppPaths.DefaultUserStateDirectory);
            File.WriteAllText(settingsPath, $"{{\"Mode\":\"Advanced\",\"Theme\":\"{theme}\",\"Language\":\"{language}\",\"WelcomeDismissed\":true}}"); // the app's own, case-sensitive names
            var (app, window) = StartAppAsUser(appExe);
            var tag = $"{language}-{theme}";
            if (window is null) { Record("Ui_" + tag, false, "no window"); CloseAppAndHost(app, tag); continue; }
            var keep = language == "fa" ? OpenChanges(window, FaRetry, FaKeep, "Ui_" + tag) : OpenChanges(window, EnRetry, EnKeep, "Ui_" + tag);
            // The engine's console window opens over the app: put the app on top, then judge the theme from what is really on screen.
            BringToFront(window);
            Thread.Sleep(2000);
            var brightness = Brightness(window.Current.BoundingRectangle);
            CaptureScreenPng($"ui-changes-{tag}.png");
            var nav = ById(window, "nav-changes")?.Current.BoundingRectangle ?? default;
            var bounds = window.Current.BoundingRectangle;
            var navOnRight = nav.Left + nav.Width / 2 > bounds.Left + bounds.Width / 2;
            Record("Ui_" + tag + "_ChangesWithUnresolvedRow", keep is not null && navOnRight == (language == "fa") && (theme == "Dark" ? brightness < 100 : brightness > 160),
                $"keepButton='{keep?.Current.Name}', navigationOnRight={navOnRight}, averageBrightness={brightness}");
            if (Navigate(window, "review", "Ui_" + tag + "_Review")) { BringToFront(window); Thread.Sleep(1500); CaptureScreenPng($"ui-review-{tag}.png"); }
            CloseAppAndHost(app, tag);
        }
        if (saved is null) File.Delete(settingsPath);
        else File.WriteAllText(settingsPath, saved);
    }

    // ------------------------------------------------------------ the scan-only portable build, actually launched

    private static void CheckPortableScanOnly()
    {
        var (app, window) = StartAppAsUser(Path.Combine(@"C:\Users\Public\RevifoxPortable", AppPaths.AppExeName));
        var optInUsable = false;
        if (window is not null)
        {
            Thread.Sleep(2000);
            if (Navigate(window, "settings", "Portable_NavigateSettings")) { Thread.Sleep(1500); optInUsable = ById(window, "apply-optin") is { Current.IsEnabled: true }; CaptureScreenPng("portable-settings.png"); }
            if (Navigate(window, "review", "Portable_NavigateReview")) { Thread.Sleep(1500); CaptureScreenPng("portable-review.png"); }
        }
        var engines = Process.GetProcessesByName(HostProcessName).Length;
        Record("Portable_LaunchesAndOffersNoChanges", window is not null && !optInUsable && engines == 0, $"window={window is not null}, applyOptInUsable={optInUsable}, engineProcesses={engines}");
        CloseAppAndHost(app, "portable");
    }

    // ------------------------------------------------------------ N1 from the UI, then Revert Everything

    private static void CheckKeepFromUi(Uia.AutomationElement window, WindowsSystemAdapter adapter)
    {
        var maps = new SetServiceStartType { Service = new EngineTargetId("MapsBroker"), StartType = ServiceStartType.Disabled };
        var mapsBefore = adapter.Detect(maps).Value;

        var keep = OpenChanges(window, EnRetry, EnKeep, "Recovery");
        if (keep is not null) Invoke(keep);
        var gone = keep is not null && WaitUntil(() => KeepButton(window, EnKeep) is null, ControlTimeoutMs);
        Record("Recovery_InterruptedChangeResolvedWithKeepFromUi", gone && adapter.Detect(maps).Value == mapsBefore,
            $"keepButton={keep is not null}, resolved={gone}, MapsBroker before={mapsBefore} after={adapter.Detect(maps).Value}, banner='{NameOf(window, "changes-banner")}'");
    }

    private static void CheckRevertEverything(Process app, Uia.AutomationElement window, string hostExe, WindowsSystemAdapter adapter,
        SetPowerSetting op, CatalogEntry entry, uint original, CatalogEntry gpu)
    {
        uint? Real() => ParsePowerUint(adapter.Detect(op).Value);
        if (!PositiveLeg(app, window, hostExe, ProductVerifier(), adapter, op, entry.Id, entry.Title, original, gpu, undo: false)) return;
        CheckExportFolder("Export_AdminOnlyFolderHoldsTheResult", entry.Id);
        if (!Navigate(window, "settings", "RevertAll_NavigateSettings")) return;
        var preview = WaitFor(() => ById(window, "revert-all-preview") is { Current.IsEnabled: true } b ? b : null, ControlTimeoutMs);
        if (preview is not null) Invoke(preview);
        var confirm = preview is null ? null : WaitFor(() => ById(window, "revert-all-confirm-check"), PlanTimeoutMs);
        var untouchedByPreview = Real() == op.Value;
        var execute = confirm is not null && Toggle(confirm, "RevertAll_Confirm") ? WaitFor(() => ById(window, "revert-all-execute") is { Current.IsEnabled: true } b ? b : null, ControlTimeoutMs) : null;
        if (execute is not null) Invoke(execute);
        var restored = execute is not null && WaitUntil(() => Real() == original, WriteTimeoutMs);
        Record("RevertEverything_PreviewThenExactRestoreFromUi", restored && untouchedByPreview,
            $"previewLeftValue={untouchedByPreview}, executed={execute is not null}, value={Real()} (original {original})");
    }

    // ------------------------------------------------------------ N3 pre-release ordering + N6 the real updater path

    private sealed class FileTransport(IReadOnlyDictionary<string, byte[]> files) : IGitHubReleaseTransport
    {
        public Task<GitHubApiResponse> FetchReleasesAsync(Uri apiUri, CancellationToken ct) => throw new InvalidOperationException("no network in the lab");
        public Task<byte[]> DownloadBytesAsync(Uri url, long maxBytes, CancellationToken ct) => Task.FromResult(files[url.AbsoluteUri]);
    }

    private static string? RecordedSemVer()
    {
        using var key = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SOFTWARE\Revifox");
        return key?.GetValue("SemVer") as string;
    }

    private static async Task CheckPreReleaseAndUpdaterAsync(string rcMsi, string msi101, string msi100)
    {
        var root = AppPaths.DefaultInstallRoot;
        var rcExit = Msiexec($"/i \"{rcMsi}\" /qn", "rc-install.log"); // logs are copied out below, pass or fail
        Record("PreRelease_Installs", rcExit == 0 && RecordedSemVer() == "1.0.1-rc.1", $"exit={rcExit}, recorded={RecordedSemVer()}");

        // The delivered installer, through the app's updater code: checksums, pinned signature, installer identity, then a locked launch.
        var name = "Revifox-1.0.1-x64.msi";
        var bytes = File.ReadAllBytes(msi101);
        var msiUrl = "https://github.com/BlackkCore/Revifox/releases/download/v1.0.1/" + name;
        var sumsUrl = "https://github.com/BlackkCore/Revifox/releases/download/v1.0.1/SHA256SUMS.txt";
        var downloads = Path.Combine(SandboxWorkDir, "updates");
        var updater = new GitHubReleaseUpdater("https://github.com/BlackkCore/Revifox", "1.0.1-rc.1",
            new FileTransport(new Dictionary<string, byte[]> { [msiUrl] = bytes, [sumsUrl] = Encoding.UTF8.GetBytes($"{Convert.ToHexString(SHA256.HashData(bytes))}  {name}\n") }),
            ProductVerifier(), downloadDirectory: downloads);
        _ = SemanticVersion.TryParse("1.0.1", out var version);
        var verified = await updater.DownloadAndVerifyAsync(new AvailableReleaseInfo(version!, "v1.0.1", "Revifox 1.0.1", "", false, null, name, msiUrl, bytes.Length, sumsUrl, null), CancellationToken.None);
        Record("Updater_VerifiesTheDeliveredInstaller", verified.Status == GitHubDownloadVerifyStatus.ReadyToInstall, $"{verified.Status}: {verified.Message}");
        if (verified.Status != GitHubDownloadVerifyStatus.ReadyToInstall) return;

        var path = verified.VerifiedMsiPath!;
        var swapRefused = true;
        var attempts = 0;
        var setupExit = -1;
        var done = new TaskCompletionSource();
        // The lab, not the product, replaces how the installer is started, to watch the held file while the real msiexec runs.
        Func<string, Task> start = held =>
        {
            var setup = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"), $"/i \"{held}\" /qn /norestart /l*v \"{Work("updater-upgrade.log")}\"") { UseShellExecute = false })!;
            _ = Task.Run(() =>
            {
                while (!setup.WaitForExit(500))
                {
                    attempts++;
                    try { File.Move(held, held + ".swapped"); swapRefused = false; }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                }
                setupExit = setup.ExitCode;
                done.SetResult();
            });
            return done.Task;
        };
        typeof(GitHubReleaseUpdater).GetProperty("StartInstaller", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(updater, start);
        var launched = updater.LaunchVerifiedInstaller(path, verified.ActualSha256!);
        if (launched) await done.Task.WaitAsync(TimeSpan.FromMinutes(10));
        Record("Updater_RealMsiexecInstallsTheHeldFile", launched && setupExit == 0 && swapRefused && attempts > 0 && RecordedSemVer() == "1.0.1",
            $"launched={launched}, msiexec={setupExit}, swapAttempts={attempts}, allRefused={swapRefused}, recorded={RecordedSemVer()}");

        var rcOver = Msiexec($"/i \"{rcMsi}\" /qn", "rc-over-stable.log");
        var reason = File.Exists(Work("rc-over-stable.log")) ? File.ReadLines(Work("rc-over-stable.log")).FirstOrDefault(l => l.Contains("Downgrades are refused", StringComparison.Ordinal))?.Trim() : null;
        Record("PreRelease_OverStableRefused", rcOver == 1603 && reason is not null && RecordedSemVer() == "1.0.1" && File.Exists(Path.Combine(root, AppPaths.AppExeName)),
            $"exit={rcOver}, recorded={RecordedSemVer()}, reason='{reason}'");
        var oldOver = Msiexec($"/i \"{msi100}\" /qn", "old-over-stable.log");
        Record("Downgrade_100_Over_101_Refused", oldOver != 0 && RecordedSemVer() == "1.0.1", $"exit={oldOver}, recorded={RecordedSemVer()}");
        CheckWatcherTask("PreRelease_UpgradeKeepsTheWatcherTask", root, elevate: false);
        var uninstall = Msiexec($"/x \"{msi101}\" /qn", "rc-final-uninstall.log");
        Record("PreRelease_FinalUninstall", uninstall == 0 && RecordedSemVer() is null, $"exit={uninstall}, recorded={RecordedSemVer() ?? "(none)"}");
        foreach (var log in Directory.EnumerateFiles(SandboxWorkDir, "*.log")) File.Copy(log, Path.Combine(SandboxOutDir, Path.GetFileName(log)), overwrite: true);
    }
}
