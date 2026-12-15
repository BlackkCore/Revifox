using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using Revifox.App.V1;
using Revifox.Engine.Windows.V1;
using Revifox.Updater;
using Revifox.WinGet;

namespace Revifox.App.Tests;

/// <summary>
/// Comprehensive automated verification for Revifox v1.0.0 across all 5 tabs:
/// Scan &amp; Boost, All 69 WinUtil Tweaks + O&amp;O ShutUp10++, Dual-Context WinGet Apps,
/// Config &amp; Updates, Deduplicated Conflict-Safe Undo &amp; Proof, and Portable Updater.
/// </summary>
public sealed class RevifoxV1Tests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public RevifoxV1Tests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"revifox-v1-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "journal.db");
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void WinUtil_catalog_includes_all_69_official_tweaks_with_zero_exclusions()
    {
        var all = WinUtilTweakCatalog.All;
        Assert.Equal(69, all.Count);
        Assert.Equal(18, all.Count(t => t.Group == TweakGroup.Essential));
        Assert.Equal(24, all.Count(t => t.Group == TweakGroup.AdvancedCaution));
        Assert.Equal(25, all.Count(t => t.Group == TweakGroup.CustomizePreferences));
        Assert.Equal(2, all.Count(t => t.Group == TweakGroup.PerformancePlans));

        // U-01 & U-02 explicitly closed: all of these must be present as manual Tweaks.
        string[] mustExist =
        [
            "WPFTweaksDisableBitLocker",
            "WPFTweaksDisableWarningForUnsignedRdp",
            "WPFTweaksRemoveEdge",
            "WPFMultiplaneOverlay",
            "WPFTweaksTelemetry",
            "WPFTweaksActivity",
            "WPFTweaksLocation",
            "WPFOOSUbutton",
            "WPFchangedns",
            "WPFAddUltPerf",
            "WPFRemoveUltPerf",
            "WPFTweaksDisableSearchIndexing",
        ];
        foreach (var id in mustExist)
            Assert.NotNull(WinUtilTweakCatalog.FindById(id));

        // Every tweak has English and Persian text and unique IDs.
        Assert.Equal(69, all.Select(t => t.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.All(all, t =>
        {
            Assert.False(string.IsNullOrWhiteSpace(t.TitleEn));
            Assert.False(string.IsNullOrWhiteSpace(t.TitleFa));
            Assert.False(string.IsNullOrWhiteSpace(t.DescriptionEn));
            Assert.False(string.IsNullOrWhiteSpace(t.DescriptionFa));
        });
    }

    [Fact]
    public async Task Scan_and_Boost_detects_issues_respects_safety_boundaries_and_produces_Before_After_report()
    {
        var backend = new SimulatedWindowsBackend();
        using var journal = new RevifoxJournalStore(_dbPath);
        var scanner = new ScanBoostEngine(backend, journal);

        var ct = TestContext.Current.CancellationToken;
        var before = await scanner.ScanAsync(ct: ct);
        Assert.NotEmpty(before.Issues);
        Assert.NotEmpty(before.ScannedAreas);
        Assert.True(before.ReclaimableTempBytes > 0);
        Assert.Equal(2, before.UnwantedAppsCount); // Copilot + Clipchamp; GamingServices preserved!

        // Strict safety boundaries: Scan & Boost NEVER auto-selects BitLocker, Edge, MPO, Privacy, Search Indexing, or Power Plan.
        Assert.DoesNotContain(before.Issues, i => i.ActionId.Contains("BitLocker", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(before.Issues, i => i.ActionId.Contains("Edge", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(before.Issues, i => i.ActionId.Contains("Telemetry", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(before.Issues, i => i.ActionId.Contains("WSearch", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(before.Issues, i => i.ActionId.Contains("Power", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(before.Issues, i => i.ActionId.Contains("GamingServices", StringComparison.OrdinalIgnoreCase));

        // Apply Changes -> automatic rescan -> Before & After report persisted
        var report = await scanner.ApplyChangesAsync(before, ct: ct);
        Assert.True(report.SucceededCount > 0);
        Assert.Equal(0, report.FailedCount);
        Assert.True(report.ActualDiskSpaceRecoveredBytes > 0);
        Assert.Equal(2, report.AppsRemoved.Count);
        Assert.Empty(report.After.Issues);

        // Xbox GamingServices preserved, WindowsSecurityHealth startup preserved, Game Mode enabled
        Assert.Contains(backend.EnumerateAppxPackages(), a => a.Name == "Microsoft.GamingServices");
        Assert.True(backend.ReadStartupState("HKCU", "WindowsSecurityHealth").Enabled);
        Assert.Equal("1", backend.ReadRegistry("HKCU", @"Software\Microsoft\GameBar", "AutoGameModeEnabled").Value);

        // Persisted proof report survives reload
        var reports = journal.GetScanReports();
        Assert.Single(reports);
        Assert.Equal(report.ActualDiskSpaceRecoveredBytes, reports[0].DiskSpaceRecoveredBytes);
    }

    [Fact]
    public void Deduplicated_Undo_preserves_earliest_original_state_and_detects_external_user_conflicts()
    {
        var backend = new SimulatedWindowsBackend();
        backend.WriteRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", "DWord", "0");

        using (var journal = new RevifoxJournalStore(_dbPath))
        {
            var engine = new WinUtilTweakEngine(backend, journal);
            var bgApps = WinUtilTweakCatalog.FindById("WPFTweaksDisableBGapps")!;
            var utc = WinUtilTweakCatalog.FindById("WPFTweaksUTC")!;

            // Repeated applies of the same tweak MUST NOT create duplicate history entries!
            var r1 = engine.ApplyTweak(bgApps);
            var r2 = engine.ApplyTweak(bgApps);
            var r3 = engine.ApplyTweak(utc);
            Assert.True(r1.Succeeded && r2.Succeeded && r3.Succeeded);

            var latest = journal.GetLatestActions();
            Assert.Equal(2, latest.Count);
            Assert.Single(latest, a => a.ActionId == "tweak.WPFTweaksDisableBGapps");
            Assert.Equal(2, latest.Single(a => a.ActionId == "tweak.WPFTweaksDisableBGapps").ApplyCount);
        }

        // Reopen journal from disk to prove persistence across app restarts!
        using (var reopened = new RevifoxJournalStore(_dbPath))
        {
            var engine = new WinUtilTweakEngine(backend, reopened);
            Assert.Equal(2, reopened.GetLatestActions().Count);

            // Simulate user manually modifying GlobalUserDisabled outside Revifox to "2"
            backend.WriteRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", "DWord", "2");

            // Global Undo All:
            // - UTC has no external conflict -> restored cleanly
            // - DisableBGapps WAS externally modified -> preserved as "2", reported as Conflict!
            var summary = engine.UndoAll();
            Assert.Equal(1, summary.RestoredCount);
            Assert.Equal(1, summary.ConflictCount);
            Assert.Equal(0, summary.FailedCount);

            // User's newer external value "2" was NOT overwritten!
            Assert.Equal("2", backend.ReadRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled").Value);
            Assert.Equal(ActionRecordState.Conflict, reopened.GetAction("tweak.WPFTweaksDisableBGapps")!.State);
            Assert.Equal(ActionRecordState.Reverted, reopened.GetAction("tweak.WPFTweaksUTC")!.State);
        }
    }

    [Fact]
    public async Task OosuLauncher_rejects_unverified_binary_and_launches_verified_binary()
    {
        var toolDir = Path.Combine(_tempDir, "oosu");
        var launched = false;

        var badLauncher = new OosuLauncher(
            downloadAsync: (_, dest, _) => File.WriteAllBytesAsync(dest, "UNSIGNED"u8.ToArray()),
            verifySignature: _ => (false, "Invalid signature"),
            launchProcess: _ => launched = true);

        var ct = TestContext.Current.CancellationToken;
        var bad = await badLauncher.DownloadVerifyAndLaunchAsync(toolDir, ct);
        Assert.False(bad.Succeeded);
        Assert.False(launched);
        Assert.False(File.Exists(Path.Combine(toolDir, "OOSU10.exe")));

        var goodLauncher = new OosuLauncher(
            downloadAsync: (_, dest, _) => File.WriteAllBytesAsync(dest, "VERIFIED"u8.ToArray()),
            verifySignature: _ => (true, "CN=O&O Software GmbH"),
            launchProcess: _ => launched = true);

        var good = await goodLauncher.DownloadVerifyAndLaunchAsync(toolDir, ct);
        Assert.True(good.Succeeded);
        Assert.True(launched);
        Assert.True(File.Exists(Path.Combine(toolDir, "OOSU10.exe")));
    }

    [Fact]
    public async Task DualContext_WinGet_broker_routes_user_apps_to_interactive_user_and_machine_apps_elevated()
    {
        var calls = new List<(string Context, string Args)>();
        var fakeLauncher = new FakeDualContextLauncher(
            elevated: args =>
            {
                calls.Add(("Elevated", string.Join(" ", args)));
                if (args[0] == "show")
                    return new WinGetProcessResult(true, 0, "Scope: machine", false);
                return new WinGetProcessResult(true, 0, "OK", false);
            },
            interactiveUser: args =>
            {
                calls.Add(("InteractiveUser", string.Join(" ", args)));
                return new WinGetProcessResult(true, 0, "OK", false);
            });

        var broker = new WinGetDualContextBroker(fakeLauncher);

        // User-scoped app (Discord) MUST execute in InteractiveUser context with --scope user (never Admin!)
        var ct = TestContext.Current.CancellationToken;
        var userRes = await broker.ExecuteAsync(DualContextAction.Install, "Discord.Discord", ct);
        Assert.Equal(BulkOutcome.Succeeded, userRes.Outcome);
        Assert.Equal(ExecutionAccountContext.InteractiveUser, userRes.ContextUsed);
        Assert.Contains(calls, c => c.Context == "InteractiveUser" && c.Args.Contains("--scope user") && c.Args.Contains("Discord.Discord"));

        // Machine-scoped app (7-Zip) runs Elevated with --scope machine
        var machineRes = await broker.ExecuteAsync(DualContextAction.Install, "7zip.7zip", ct);
        Assert.Equal(BulkOutcome.Succeeded, machineRes.Outcome);
        Assert.Equal(ExecutionAccountContext.MachineElevated, machineRes.ContextUsed);
        Assert.Contains(calls, c => c.Context == "Elevated" && c.Args.Contains("--scope machine") && c.Args.Contains("7zip.7zip"));
    }

    [Fact]
    public void Config_and_Updates_supports_3_reversible_update_profiles_features_backup_and_restore_points()
    {
        var backend = new SimulatedWindowsBackend();
        using var journal = new RevifoxJournalStore(_dbPath);
        var cfg = new ConfigUpdatesEngine(backend, journal);
        var tweaks = new WinUtilTweakEngine(backend, journal);

        // 5 required Windows Features
        var features = cfg.QueryFeatures(TestContext.Current.CancellationToken);
        Assert.Equal(5, features.Count);

        // 3 WinUtil-matching Update Profiles + real active-state detection
        Assert.Equal(WindowsUpdateDetectedState.WindowsDefault, cfg.DetectActiveUpdateProfileState());

        var rec = cfg.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.RecommendedStable);
        Assert.True(rec.Succeeded);
        Assert.Equal(WindowsUpdateDetectedState.RecommendedStable, cfg.DetectActiveUpdateProfileState());

        var dis = cfg.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.DisableUpdates);
        Assert.True(dis.Succeeded);
        Assert.Equal(WindowsUpdateDetectedState.DisableUpdates, cfg.DetectActiveUpdateProfileState());
        Assert.Equal(4, backend.ReadService("wuauserv").StartType);
        Assert.False(backend.ReadScheduledTask(@"\Microsoft\Windows\WindowsUpdate\Scheduled Start").Enabled);

        // Switching from Disable Updates back to Windows Default restores services & tasks and preserves unrelated org policies
        backend.WriteRegistry("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "WUServer", "String", "https://wsus.corp.local");
        var def = cfg.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.WindowsDefault);
        Assert.True(def.Succeeded);
        Assert.Equal(WindowsUpdateDetectedState.WindowsDefault, cfg.DetectActiveUpdateProfileState());
        Assert.Equal(3, backend.ReadService("wuauserv").StartType);
        Assert.True(backend.ReadScheduledTask(@"\Microsoft\Windows\WindowsUpdate\Scheduled Start").Enabled);
        Assert.Equal("https://wsus.corp.local", backend.ReadRegistry("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "WUServer").Value);

        // Pre-existing WinUtil-disabled state (read-only detection without applying anything)
        backend.SetServiceStartType("wuauserv", 4);
        backend.WriteRegistry("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate", "DWord", "1");
        Assert.Equal(WindowsUpdateDetectedState.DisableUpdates, cfg.DetectActiveUpdateProfileState());
        Assert.Equal(4, backend.ReadService("wuauserv").StartType); // Detection never modifies settings!

        // Mixed/custom deferral policy -> CustomMixed (never falsely claims Default or Recommended)
        backend.SetServiceStartType("wuauserv", 3);
        backend.WriteRegistry("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate", "Remove", null, removeValue: true);
        backend.WriteRegistry("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "DeferFeatureUpdatesPeriodInDays", "DWord", "90");
        Assert.Equal(WindowsUpdateDetectedState.CustomMixed, cfg.DetectActiveUpdateProfileState());

        // Restore clean default before Undo check
        cfg.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.WindowsDefault);
        var undo = tweaks.UndoAction("config.updateprofile");
        Assert.True(undo.Restored);

        // Export & Import Config round-trip
        var exported = cfg.ExportConfigJson(["7zip.7zip", "Discord.Discord"]);
        var parsed = cfg.ParseConfigJson(exported);
        Assert.NotNull(parsed);
        Assert.Equal(Revifox.Engine.Windows.V1.BuildInfo.Version, parsed!.AppVersion);
        Assert.Contains("7zip.7zip", parsed.SelectedAppIds);

        // Restore Point list, create, delete
        var rpCreated = cfg.CreateRestorePoint("Unit Test RP", enableProtectionIfOff: true);
        Assert.True(rpCreated.RestorePointCreated);
        Assert.True(cfg.ListRestorePoints().Count >= 2);
        Assert.True(cfg.DeleteRestorePoint((uint)rpCreated.SequenceNumber!.Value));
    }

    [Theory]
    [InlineData("1.0.1", true)]
    [InlineData("2.10.0-beta.1", true)]
    [InlineData("1.0", true)]
    [InlineData("..\\..\\evil", false)]
    [InlineData("1.0.1/../x", false)]
    [InlineData("", false)]
    [InlineData("1.0.1\n", false)]
    public void Release_tag_must_be_a_plain_version_because_it_names_a_folder(string tag, bool ok) =>
        Assert.Equal(ok, PortableReleaseUpdater.IsPlainVersion(tag));

    [Theory]
    [InlineData("1.0.0", "v1.0.1", true)]   // a 1.0.0 client sees the 1.0.1 release
    [InlineData("1.0.1", "v1.0.1", false)]
    [InlineData("1.0.1", "v1.0.0", false)]  // never offers a downgrade
    public async Task A_client_offers_only_a_newer_release(string current, string tag, bool expected)
    {
        var json = "{\"tag_name\":\"" + tag + "\",\"name\":\"r\",\"body\":\"\",\"html_url\":\"https://github.com/BlackkCore/Revifox/releases/tag/" + tag + "\",\"assets\":[]}";
        var updater = new PortableReleaseUpdater(currentVersion: current, getStringAsync: (_, _) => Task.FromResult(json));
        Assert.Equal(expected, (await updater.CheckForUpdateAsync(TestContext.Current.CancellationToken)).UpdateAvailable);
    }

    [Fact]
    public async Task The_update_check_never_throws_offline_or_with_no_release_and_refuses_an_unsafe_tag()
    {
        var ct = TestContext.Current.CancellationToken;
        Assert.Equal("BlackkCore/Revifox", PortableReleaseUpdater.DefaultRepository);   // the shipped build asks the official repository

        var offline = await new PortableReleaseUpdater("1.0.1", getStringAsync: (_, _) => throw new System.Net.Http.HttpRequestException("Offline")).CheckForUpdateAsync(ct);
        Assert.False(offline.UpdateAvailable);

        var none = await new PortableReleaseUpdater("1.0.1", getStringAsync: (_, _) => throw new System.Net.Http.HttpRequestException("nf", null, System.Net.HttpStatusCode.NotFound)).CheckForUpdateAsync(ct);
        Assert.False(none.UpdateAvailable);

        // The tag becomes a staging folder name, so a traversal-looking tag must never read as an update.
        var traversal = await new PortableReleaseUpdater("1.0.1", getStringAsync: (_, _) => Task.FromResult("{\"tag_name\":\"v9.9.9/../../x\",\"assets\":[]}")).CheckForUpdateAsync(ct);
        Assert.False(traversal.UpdateAvailable);
    }

    [Fact]
    public void The_version_comes_from_the_build_and_matches_the_product_version_and_manifest()
    {
        var repo = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var props = File.ReadAllText(Path.Combine(repo, "Directory.Build.props"));
        var version = System.Text.RegularExpressions.Regex.Match(props, "<Version>([^<]+)</Version>").Groups[1].Value;
        Assert.Equal(version, Revifox.Engine.Windows.V1.BuildInfo.Version);
        var manifest = File.ReadAllText(Path.Combine(repo, "src", "Revifox.App", "app.manifest"));
        Assert.Contains($"version=\"{version.Split('-')[0]}.0\"", manifest);
    }

    [Fact]
    public async Task PortableReleaseUpdater_verifies_SHA256_and_rejects_tampered_zip()
    {
        var srcZip = Path.Combine(_tempDir, "Revifox-1.1.0-win-x64.zip");
        using (var archive = ZipFile.Open(srcZip, ZipArchiveMode.Create))
        {
            var entry = archive.CreateEntry("Revifox.App.exe");
            using var w = new StreamWriter(entry.Open());
            w.Write("PORTABLE-BINARY-STUB");
        }
        var realSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(srcZip)));
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKeyPem = ecdsa.ExportSubjectPublicKeyInfoPem();
        var validSigB64 = Convert.ToBase64String(
            ecdsa.SignData(File.ReadAllBytes(srcZip), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

        const string releaseJson = """
            {
              "tag_name": "v1.1.0",
              "name": "Revifox 1.1.0",
              "body": "Portable release",
              "html_url": "https://github.com/BlackkCore/Revifox/releases/tag/v1.1.0",
              "assets": [
                { "name": "Revifox-1.1.0-win-x64.zip", "browser_download_url": "https://example.test/Revifox-1.1.0-win-x64.zip" },
                { "name": "Revifox-1.1.0-win-x64.zip.sig256", "browser_download_url": "https://example.test/Revifox-1.1.0-win-x64.zip.sig256" },
                { "name": "SHA256SUMS.txt", "browser_download_url": "https://example.test/SHA256SUMS.txt" }
              ]
            }
            """;

        var updater = new PortableReleaseUpdater(
            currentVersion: "1.0.0",
            getStringAsync: (url, _) => Task.FromResult(
                url.EndsWith("SHA256SUMS.txt") ? $"{realSha}  Revifox-1.1.0-win-x64.zip\n" :
                url.EndsWith(".sig256") ? validSigB64 :
                releaseJson),
            downloadFileAsync: (_, dest, _) => { File.Copy(srcZip, dest, overwrite: true); return Task.CompletedTask; },
            publicKeyPem: publicKeyPem);

        var ct = TestContext.Current.CancellationToken;
        var check = await updater.CheckForUpdateAsync(ct);
        Assert.True(check.UpdateAvailable);
        Assert.Equal("1.1.0", check.LatestVersion);

        var applied = await updater.DownloadAndVerifyUpdateAsync(check, Path.Combine(_tempDir, "stage-ok"), ct);
        Assert.True(applied.Succeeded);
        Assert.True(File.Exists(Path.Combine(applied.StagedFolder!, "Revifox.App.exe")));

        // Tampered SHA256 MUST fail
        var tamperedUpdater = new PortableReleaseUpdater(
            currentVersion: "1.0.0",
            getStringAsync: (url, _) => Task.FromResult(
                url.EndsWith("SHA256SUMS.txt") ? new string('0', 64) + "  Revifox-1.1.0-win-x64.zip\n" :
                url.EndsWith(".sig256") ? validSigB64 :
                releaseJson),
            downloadFileAsync: (_, dest, _) => { File.Copy(srcZip, dest, overwrite: true); return Task.CompletedTask; },
            publicKeyPem: publicKeyPem);

        var rejected = await tamperedUpdater.DownloadAndVerifyUpdateAsync(check, Path.Combine(_tempDir, "stage-bad"), ct);
        Assert.False(rejected.Succeeded);
    }

    [Fact]
    public async Task PortableReleaseUpdater_verifies_EcdsaP256_Sig256_and_rejects_invalid_or_missing_signature()
    {
        var srcZip = Path.Combine(_tempDir, "Revifox-1.2.0-win-x64.zip");
        using (var archive = ZipFile.Open(srcZip, ZipArchiveMode.Create))
        {
            var entry = archive.CreateEntry("Revifox.App.exe");
            using var w = new StreamWriter(entry.Open());
            w.Write("SIGNED-PORTABLE-BINARY-STUB");
        }
        var realSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(srcZip)));

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKeyPem = ecdsa.ExportSubjectPublicKeyInfoPem();
        var validSigB64 = Convert.ToBase64String(
            ecdsa.SignData(File.ReadAllBytes(srcZip), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

        const string signedReleaseJson = """
            {
              "tag_name": "v1.2.0",
              "name": "Revifox 1.2.0",
              "body": "Signed portable release",
              "html_url": "https://github.com/BlackkCore/Revifox/releases/tag/v1.2.0",
              "assets": [
                { "name": "Revifox-1.2.0-win-x64.zip", "browser_download_url": "https://example.test/Revifox-1.2.0-win-x64.zip" },
                { "name": "Revifox-1.2.0-win-x64.zip.sig256", "browser_download_url": "https://example.test/Revifox-1.2.0-win-x64.zip.sig256" },
                { "name": "SHA256SUMS.txt", "browser_download_url": "https://example.test/SHA256SUMS.txt" }
              ]
            }
            """;

        var ct = TestContext.Current.CancellationToken;

        // 1. Valid SHA-256 + valid ECDSA P-256 .sig256 -> succeeds
        var validUpdater = new PortableReleaseUpdater(
            currentVersion: "1.0.0",
            getStringAsync: (url, _) => Task.FromResult(
                url.EndsWith("SHA256SUMS.txt") ? $"{realSha}  Revifox-1.2.0-win-x64.zip\n" :
                url.EndsWith(".sig256") ? validSigB64 :
                signedReleaseJson),
            downloadFileAsync: (_, dest, _) => { File.Copy(srcZip, dest, overwrite: true); return Task.CompletedTask; },
            publicKeyPem: publicKeyPem);

        var check = await validUpdater.CheckForUpdateAsync(ct);
        Assert.True(check.UpdateAvailable);
        Assert.NotNull(check.Sig256Url);
        var ok = await validUpdater.DownloadAndVerifyUpdateAsync(check, Path.Combine(_tempDir, "stage-sig-ok"), ct);
        Assert.True(ok.Succeeded);
        Assert.Contains("ECDSA P-256", ok.Message);

        // 2. Wrong/corrupted .sig256 -> rejected
        var badSigUpdater = new PortableReleaseUpdater(
            currentVersion: "1.0.0",
            getStringAsync: (url, _) => Task.FromResult(
                url.EndsWith("SHA256SUMS.txt") ? $"{realSha}  Revifox-1.2.0-win-x64.zip\n" :
                url.EndsWith(".sig256") ? Convert.ToBase64String(new byte[64]) :
                signedReleaseJson),
            downloadFileAsync: (_, dest, _) => { File.Copy(srcZip, dest, overwrite: true); return Task.CompletedTask; },
            publicKeyPem: publicKeyPem);

        var badSig = await badSigUpdater.DownloadAndVerifyUpdateAsync(check, Path.Combine(_tempDir, "stage-sig-bad"), ct);
        Assert.False(badSig.Succeeded);
        Assert.Contains("ECDSA P-256", badSig.Message);

        // 3. Missing .sig256 when a public key is pinned -> rejected (fail-closed)
        var missingSigCheck = check with { Sig256Url = null };
        var missingSig = await validUpdater.DownloadAndVerifyUpdateAsync(missingSigCheck, Path.Combine(_tempDir, "stage-sig-missing"), ct);
        Assert.False(missingSig.Succeeded);
        Assert.Contains(".sig256", missingSig.Message);

        // 4. Missing public key -> rejected (fail-closed)
        var missingKeyUpdater = new PortableReleaseUpdater(
            currentVersion: "1.0.0",
            getStringAsync: (url, _) => Task.FromResult(
                url.EndsWith("SHA256SUMS.txt") ? $"{realSha}  Revifox-1.2.0-win-x64.zip\n" :
                url.EndsWith(".sig256") ? validSigB64 :
                signedReleaseJson),
            downloadFileAsync: (_, dest, _) => { File.Copy(srcZip, dest, overwrite: true); return Task.CompletedTask; },
            publicKeyPem: "");
        var missingKey = await missingKeyUpdater.DownloadAndVerifyUpdateAsync(check, Path.Combine(_tempDir, "stage-key-missing"), ct);
        Assert.False(missingKey.Succeeded);
        Assert.Contains("public key", missingKey.Message, StringComparison.OrdinalIgnoreCase);

        // 5. Pinned production UpdateSignatureKey.PublicKeyPem is configured and valid
        Assert.True(UpdateSignatureKey.IsConfigured);
    }

    [Fact]
    public async Task ScanBoostViewModel_hides_empty_run_KPIs_when_reopened_with_persisted_baseline_and_UndoProof_parses_ISO_under_fa_IR()
    {
        var prevCulture = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            using var runtime = new RevifoxRuntime(new SimulatedWindowsBackend(), new RevifoxJournalStore(_dbPath), isSimulated: true);
            var baseline = new PersistedWindowsSnapshot(DateTimeOffset.UtcNow.AddHours(-2), 15.0, 8.0, 16.0, 50.0, 110, 18.0, 200.0, 476.0);
            runtime.Journal.SaveWindowsSnapshot(RevifoxJournalStore.WindowsBaselineSlot, baseline);
            runtime.Journal.RecordApply("tweak.test", "Test Tweak", "Essential", "Tweaks", ActionReversibility.Reversible, ActionRecordState.Applied, null, null, "Applied.");

            var services = new Revifox.App.Shell.AppServices(
                new Revifox.App.Shell.AppSettings(),
                new Revifox.App.Data.FixtureAppData(Revifox.App.Data.FixtureScenario.Healthy))
            {
                V1 = runtime,
            };

            // Reopening with persisted baseline shows baseline section, NOT empty 4-KPI tiles from an unrun session
            var scanVm = new Revifox.App.Screens.ScanBoostViewModel(services);
            Assert.True(scanVm.ShowBeforeAfter);
            Assert.False(scanVm.HasRunSummary);
            Assert.True(scanVm.HasWindowsBaseline);

            // Undo & Proof parses ISO UTC timestamps cleanly under Persian fa-IR culture
            System.Globalization.CultureInfo.CurrentCulture = System.Globalization.CultureInfo.GetCultureInfo("fa-IR");
            using (var undoVm = new Revifox.App.Screens.UndoProofViewModel(services))
            {
                undoVm.Reload();
                Assert.Single(undoVm.Actions);
                Assert.Matches(@"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$", undoVm.Actions[0].UpdatedLocal);
            }

            // AppsGridViewModel LoadInstalledInventoryAsync(preserveBanner: true) keeps batch summary intact
            var appsVm = new Revifox.App.Screens.AppsGridViewModel(services);
            appsVm.SwitchToAppxViewCommand.Execute(null);
            Assert.True(appsVm.IsAppxView);
            await appsVm.RefreshAppxAsync();
            var calc = appsVm.AppxSections.SelectMany(s => s.Items).Single(i => i.Id == "appx.calculator");
            calc.IsSelected = true;
            await appsVm.RunAppxBatchAsync(install: true);
            Assert.True(calc.IsInstalled);
            Assert.False(calc.IsProvisioned); // Installing via Store/WinGet must not falsely mark OS-provisioned

            // Disposing runtime / journal safely ignores late UI reads instead of throwing InvalidOperationException
            runtime.Dispose();
            Assert.Empty(runtime.Journal.GetLatestActions());
            Assert.Empty(runtime.Journal.GetScanReports());
            Assert.Null(runtime.Journal.LoadWindowsSnapshot(RevifoxJournalStore.WindowsBaselineSlot));
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentCulture = prevCulture;
        }
    }

    [Fact]
    public async Task AppsGridViewModel_Appx_batch_continues_after_failures_offers_Store_fallback_and_refreshes_actual_state()
    {
        var backend = new SimulatedWindowsBackend();
        // Start with none of calculator, solitaire, camera, devhome installed.
        using var journal = new RevifoxJournalStore(_dbPath);

        var wingetCalls = new List<string>();
        var scriptBackend = new AppxTestBackend(backend, _ => (-1, "", "Unused"));

        using var runtime = new RevifoxRuntime(scriptBackend, journal, isSimulated: false, interactiveWinGetOverride: args =>
        {
            wingetCalls.Add(string.Join(" ", args));
            var joined = string.Join(" ", args);
            if (joined.Contains("9WZDNCRFHWD2", StringComparison.OrdinalIgnoreCase))
                return (AppxRemovalEngine.WinGetNoApplicationsFound, "No package found matching input criteria.", "");
            if (joined.Contains("9WZDNCRFHVN5", StringComparison.OrdinalIgnoreCase))
            {
                if (args[0] == "search") return (0, "Windows Calculator 9WZDNCRFHVN5 Unknown", "");
                scriptBackend.MarkInstalled("Microsoft.WindowsCalculator");
                return (0, "Successfully installed", "");
            }
            if (joined.Contains("9WZDNCRFJBBG", StringComparison.OrdinalIgnoreCase))
            {
                if (args[0] == "search") return (0, "Windows Camera 9WZDNCRFJBBG Unknown", "");
                return (unchecked((int)0x8A15002A), "", "Network download failed");
            }
            return (-1, "", "Unexpected");
        });

        var testServices = new Revifox.App.Shell.AppServices(
            new Revifox.App.Shell.AppSettings(),
            new Revifox.App.Data.FixtureAppData(Revifox.App.Data.FixtureScenario.Healthy))
        {
            V1 = runtime,
        };

        var openedUris = new List<string>();
        var appsVm = new Revifox.App.Screens.AppsGridViewModel(testServices)
        {
            OpenStoreUri = uri => { openedUris.Add(uri); return true; },
        };
        await appsVm.RefreshAppxAsync();

        var allRows = appsVm.AppxSections.SelectMany(s => s.Items).ToDictionary(i => i.Id, StringComparer.OrdinalIgnoreCase);
        var solitaire = allRows["appx.solitaire"];
        var devHome = allRows["appx.devhome"];
        var camera = allRows["appx.camera"];
        var calc = allRows["appx.calculator"];

        solitaire.IsSelected = true;
        devHome.IsSelected = true;
        camera.IsSelected = true;
        calc.IsSelected = true;

        await appsVm.RunAppxBatchAsync(install: true);

        // Batch continued after Solitaire fallback, Dev Home unavailable, and Camera failure -> Calculator installed and detected!
        Assert.True(calc.IsInstalled);
        Assert.False(solitaire.IsInstalled);
        Assert.False(camera.IsInstalled);
        Assert.False(devHome.IsInstalled);

        Assert.Equal("Reinstallation Unavailable", devHome.StatusText);
        Assert.True(solitaire.CanOpenStoreFallback);
        Assert.Equal("ms-windows-store://pdp/?productid=9WZDNCRFHWD2", solitaire.FallbackStoreUri);
        Assert.Contains("0x8A15002A", camera.StatusText);
        Assert.True(camera.CanOpenStoreFallback);

        // Opening Microsoft Store MUST NOT mark Solitaire installed or report install success!
        Assert.True(appsVm.OpenAppxStore(solitaire));
        Assert.Single(openedUris, "ms-windows-store://pdp/?productid=9WZDNCRFHWD2");
        Assert.False(solitaire.IsInstalled);
        Assert.Contains("Microsoft Store", solitaire.StatusText);

        // Store URI validator refuses non-Store schemes and injection attempts
        Assert.False(Revifox.App.Shell.WebLinks.OpenMicrosoftStore("https://apps.microsoft.com/detail/9WZDNCRFHWD2"));
        Assert.False(Revifox.App.Shell.WebLinks.OpenMicrosoftStore("ms-windows-store://pdp/?productid=bad&cmd=calc"));
    }

    [Fact]
    public async Task ScanBoostViewModel_displays_accurate_status_badges_and_summary_breakdown_without_false_problems()
    {
        var backend = new SimulatedWindowsBackend();
        using var runtime = new RevifoxRuntime(backend, new RevifoxJournalStore(_dbPath), isSimulated: true);
        var services = new Revifox.App.Shell.AppServices(
            new Revifox.App.Shell.AppSettings(),
            new Revifox.App.Data.FixtureAppData(Revifox.App.Data.FixtureScenario.Healthy))
        {
            V1 = runtime,
        };

        var scanVm = new Revifox.App.Screens.ScanBoostViewModel(services);
        await scanVm.StartScanAsync();

        Assert.NotEmpty(scanVm.Issues);
        Assert.Contains(scanVm.Issues, i => i.StatusLabel == "Recommended");
        Assert.Contains(scanVm.Issues, i => i.StatusLabel == "Maintenance");
        Assert.Contains(scanVm.Issues, i => i.StatusLabel == "Optional");
        Assert.Contains("Recommended", scanVm.SummaryText);
        Assert.Contains("Maintenance", scanVm.SummaryText);
        Assert.Contains("Optional", scanVm.SummaryText);

        // Scanned Areas accurately show Maintenance, Optional, Recommended, and Info rather than lumping everything into Action Needed
        Assert.Contains(scanVm.ScannedAreas, a => a.StatusLabel == "Maintenance");
        Assert.Contains(scanVm.ScannedAreas, a => a.StatusLabel == "Optional");
        Assert.Contains(scanVm.ScannedAreas, a => a.StatusLabel == "Recommended");
        Assert.Contains(scanVm.ScannedAreas, a => a.StatusLabel == "Info");
        Assert.DoesNotContain(scanVm.ScannedAreas, a => a.StatusLabel == "Action Needed");
    }

    private sealed class AppxTestBackend(
        SimulatedWindowsBackend inner,
        Func<IReadOnlyList<string>, (int ExitCode, string StdOut, string StdErr)> winGetHandler) : INativeWindowsBackend
    {
        private readonly List<InstalledAppxInfo> _extraInstalled = [];
        public void MarkInstalled(string packageName) =>
            _extraInstalled.Add(new(packageName, $"{packageName}_1.0.0_x64__8wekyb3d8bbwe", "CN=Microsoft"));

        public InteractiveUserInfo InteractiveUser => inner.InteractiveUser;
        public RegistryValueSnapshot ReadRegistry(string hive, string path, string name) => inner.ReadRegistry(hive, path, name);
        public bool WriteRegistry(string hive, string path, string name, string valueKind, string? value, bool removeValue = false) => inner.WriteRegistry(hive, path, name, valueKind, value, removeValue);
        public ServiceStateSnapshot ReadService(string serviceName) => inner.ReadService(serviceName);
        public bool SetServiceStartType(string serviceName, int startType, bool stopIfDisabling = false, bool startIfEnabling = false, bool? delayedAutoStart = null) => inner.SetServiceStartType(serviceName, startType, stopIfDisabling, startIfEnabling, delayedAutoStart);
        public TaskStateSnapshot ReadScheduledTask(string taskPath) => inner.ReadScheduledTask(taskPath);
        public bool SetScheduledTaskEnabled(string taskPath, bool enabled) => inner.SetScheduledTaskEnabled(taskPath, enabled);
        public IReadOnlyList<StartupAppInfo> EnumerateStartupApps() => inner.EnumerateStartupApps();
        public StartupStateSnapshot ReadStartupState(string scope, string name) => inner.ReadStartupState(scope, name);
        public bool SetStartupEnabled(string scope, string name, bool enabled) => inner.SetStartupEnabled(scope, name, enabled);
        public IReadOnlyList<InstalledAppxInfo> EnumerateAppxPackages() => [.. inner.EnumerateAppxPackages(), .. _extraInstalled];
        public bool RemoveAppxPackage(string packageNamePattern) => inner.RemoveAppxPackage(packageNamePattern);
        public IReadOnlyList<CleanupCategoryInfo> MeasureCleanupCategories() => inner.MeasureCleanupCategories();
        public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanCleanupCategory(string categoryId) => inner.CleanCleanupCategory(categoryId);
        public long MeasureSafeTempAndCacheBytes(out IReadOnlyList<(string Label, string Path, long Bytes)> breakdown) => inner.MeasureSafeTempAndCacheBytes(out breakdown);
        public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanSafeTempAndCaches() => inner.CleanSafeTempAndCaches();
        public (int ExitCode, string StdOut, string StdErr) RunSystemTool(string executableName, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default) =>
            executableName.Contains("winget", StringComparison.OrdinalIgnoreCase) ? winGetHandler(args) : inner.RunSystemTool(executableName, args, timeout, ct);
        public string? ReadWindowsEdition() => inner.ReadWindowsEdition();
        public bool? ReadOptionalFeatureEnabled(string featureName, CancellationToken ct = default) => inner.ReadOptionalFeatureEnabled(featureName, ct);
        public (bool Ok, bool RebootRequired, string Detail) SetOptionalFeatureEnabled(string featureName, bool enable, CancellationToken ct = default) => inner.SetOptionalFeatureEnabled(featureName, enable, ct);
        public IReadOnlyList<RestorePointEntry> ListRestorePoints() => inner.ListRestorePoints();
        public Revifox.Engine.Windows.RestorePointBatchDecision AttemptCreateRestorePoint(string description, bool enableProtectionIfOff) => inner.AttemptCreateRestorePoint(description, enableProtectionIfOff);
        public bool DeleteRestorePoint(uint sequenceNumber) => inner.DeleteRestorePoint(sequenceNumber);
        public DiagnosticsSnapshot CollectDiagnostics() => inner.CollectDiagnostics();
        public void BroadcastSettingsChange() => inner.BroadcastSettingsChange();
        public void RestartExplorer() => inner.RestartExplorer();
    }

    private sealed class FakeDualContextLauncher(
        Func<IReadOnlyList<string>, WinGetProcessResult> elevated,
        Func<IReadOnlyList<string>, WinGetProcessResult> interactiveUser) : IDualContextProcessLauncher
    {
        public bool IsInteractiveUserDifferentFromProcess() => true;
        public Task<WinGetProcessResult> RunElevatedAsync(IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct) => Task.FromResult(elevated(args));
        public Task<WinGetProcessResult> RunAsInteractiveUserAsync(IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct) => Task.FromResult(interactiveUser(args));
    }
}
