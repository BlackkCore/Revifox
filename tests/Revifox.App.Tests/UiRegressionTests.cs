using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Presenters;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;
using Revifox.Updater;

namespace Revifox.App.Tests;

/// <summary>
/// Regression and adversarial tests for UI, IPC client, results measurement, Revert Everything,
/// and GitHub Releases updater remediations.
/// </summary>
public sealed class UiRegressionTests
{
    private static readonly CancellationToken Ct = CancellationToken.None;

    // ---- adversarial pipe squatting & launched-process identity binding ----

    [Fact]
    public async Task H2_M1_launched_engine_identity_check_rejects_pipe_squatter_and_exited_process()
    {
        var pipeName = EnginePipe.GenerateSessionPipeName();
        using var squatterServer = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accept = squatterServer.WaitForConnectionAsync(Ct);

        // Squatter runs as the SAME user in the SAME session (this process), but the UI expects a DIFFERENT launched PID!
        var wrongPidCheck = new LaunchedEngineIdentityCheck(
            expectedPid: Process.GetCurrentProcess().Id + 99999,
            expectedProcessHasExited: () => false,
            expectedImagePath: null,
            requireElevatedWhenReadable: false);

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            EnginePipe.ConnectAsync(pipeName, TimeSpan.FromSeconds(5), wrongPidCheck, Ct));
        await accept;
        squatterServer.Disconnect();

        // Exited launched process must also be rejected (prevents PID reuse attacks).
        var pipeName2 = EnginePipe.GenerateSessionPipeName();
        using var server2 = new NamedPipeServerStream(pipeName2, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accept2 = server2.WaitForConnectionAsync(Ct);
        var exitedCheck = new LaunchedEngineIdentityCheck(
            expectedPid: Process.GetCurrentProcess().Id,
            expectedProcessHasExited: () => true,
            expectedImagePath: null,
            requireElevatedWhenReadable: false);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            EnginePipe.ConnectAsync(pipeName2, TimeSpan.FromSeconds(5), exitedCheck, Ct));
        await accept2;
        server2.Disconnect();

        // Matching live PID + matching image path is accepted.
        var pipeName3 = EnginePipe.GenerateSessionPipeName();
        using var server3 = new NamedPipeServerStream(pipeName3, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accept3 = server3.WaitForConnectionAsync(Ct);
        var selfPath = Environment.ProcessPath!;
        var matchingCheck = new LaunchedEngineIdentityCheck(
            expectedPid: Process.GetCurrentProcess().Id,
            expectedProcessHasExited: () => false,
            expectedImagePath: selfPath,
            requireElevatedWhenReadable: false);
        using var stream = await EnginePipe.ConnectAsync(pipeName3, TimeSpan.FromSeconds(5), matchingCheck, Ct);
        await accept3;
        Assert.True(stream.CanRead);

        // Wrong image path is rejected even if PID matches.
        var pipeName4 = EnginePipe.GenerateSessionPipeName();
        using var server4 = new NamedPipeServerStream(pipeName4, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accept4 = server4.WaitForConnectionAsync(Ct);
        var wrongPathCheck = new LaunchedEngineIdentityCheck(
            expectedPid: Process.GetCurrentProcess().Id,
            expectedProcessHasExited: () => false,
            expectedImagePath: @"C:\Program Files\Revifox\Revifox.Engine.Host.exe",
            requireElevatedWhenReadable: false);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            EnginePipe.ConnectAsync(pipeName4, TimeSpan.FromSeconds(5), wrongPathCheck, Ct));
        await accept4;
    }

    // ---- H3 + E4: real journal-derived applied-changes.json + per-fix honesty ----

    [Fact]
    public void H3_E4_applied_changes_source_excludes_dry_run_distinguishes_verdicts_and_flags_shared_batch_honestly()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "revifox-h3-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var t0 = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);
            var jsonPath = Path.Combine(tempDir, AppPaths.AppliedChangesFileName);
            var doc = new AppliedChangesExportDocument
            {
                SchemaVersion = AppliedChangesExportDocument.CurrentSchemaVersion,
                UpdatedUtc = t0.AddDays(5),
                Changes =
                [
                    // Two fixes applied in the SAME batch (shared-batch window -> must flag SharedBatchWindow = true)
                    new AppliedChangeExportRecord { ChangeId = "b1:0", BatchId = "b1", EntryId = "fix-a", Title = "Disable Service A", AppliedAtUtc = t0, State = "Verified", IsReverted = false },
                    new AppliedChangeExportRecord { ChangeId = "b1:1", BatchId = "b1", EntryId = "fix-b", Title = "Disable Service B", AppliedAtUtc = t0.AddSeconds(1), State = "Verified", IsReverted = false },
                    // Dry-run / in-flight row MUST be ignored!
                    new AppliedChangeExportRecord { ChangeId = "dry:0", BatchId = "dry", EntryId = "fix-dry", Title = "Dry Run Fix", AppliedAtUtc = t0.AddHours(1), State = "NotApplied", IsReverted = false },
                    new AppliedChangeExportRecord { ChangeId = "inflight:0", BatchId = "inflight", EntryId = "fix-mid", Title = "Applying Fix", AppliedAtUtc = t0.AddHours(2), State = "Applying", IsReverted = false },
                    // Reverted before enough post-change boots -> NotEnoughData (never pending forever)
                    new AppliedChangeExportRecord { ChangeId = "b2:0", BatchId = "b2", EntryId = "fix-reverted", Title = "Reverted Fix", AppliedAtUtc = t0.AddDays(2), State = "Reverted", IsReverted = true, RevertedAtUtc = t0.AddDays(2).AddHours(1) },
                ],
            };
            File.WriteAllBytes(jsonPath, JsonSerializer.SerializeToUtf8Bytes(doc, AppliedChangesJsonContext.Default.AppliedChangesExportDocument));

            var source = new EngineJournalAppliedChangeSource(jsonPath);
            var read = source.Read();
            Assert.Equal(3, read.Count);
            Assert.DoesNotContain(read, c => c.EntryId is "fix-dry" or "fix-mid");

            // Boot samples: 3 boots before t0 (40s) and 3 boots after t0 (30s) -> meaningful improvement for b1!
            var boots = new[]
            {
                new BootRecord(t0.AddDays(-3), BootType.Cold, 40_000, 15_000, 25_000, 0),
                new BootRecord(t0.AddDays(-2), BootType.Cold, 40_500, 15_000, 25_500, 0),
                new BootRecord(t0.AddDays(-1), BootType.Cold, 39_500, 15_000, 24_500, 0),
                new BootRecord(t0.AddHours(6), BootType.Cold, 30_000, 12_000, 18_000, 0),
                new BootRecord(t0.AddHours(12), BootType.Cold, 29_500, 12_000, 17_500, 0),
                new BootRecord(t0.AddHours(18), BootType.Cold, 30_500, 12_000, 18_500, 0),
            };

            var measurements = ChangeMeasurement.Measure(read, boots, []);
            Assert.Equal(3, measurements.Count);
            Assert.Equal(ComparisonOutcome.Improved, measurements[0].Result!.Outcome);
            Assert.Equal(ComparisonOutcome.Improved, measurements[1].Result!.Outcome);
            Assert.Equal(ComparisonOutcome.NotEnoughData, measurements[2].Result!.Outcome);

            var sharedRow = new ComparisonRow(MetricKeys.BootSeconds, measurements[0].Result!, measurements[0].Change.EntryId, measurements[0].Change.Title, measurements[0].Change.AppliedAtUtc, measurements[0].Change.IsReverted, SharedBatchWindow: true);
            var view = ComparisonPresenter.View(sharedRow, advanced: true);
            Assert.Contains("Disable Service A", view.Metric);
            Assert.Contains("same batch", view.Note!, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    // ---- UI Undo availability matches engine rules ----

    [Fact]
    public async Task M4_changes_ui_enables_undo_only_for_verified_and_conflict_rows()
    {
        var history = new[]
        {
            new ChangeRecord("b:0", "e-verified", WireChangeState.Verified, ""),
            new ChangeRecord("b:1", "e-conflict", WireChangeState.Conflict, "drifted"),
            new ChangeRecord("b:2", "e-applied", WireChangeState.Applied, "unverified"),
            new ChangeRecord("b:3", "e-applying", WireChangeState.Applying, "interrupted"),
            new ChangeRecord("b:4", "e-reverted", WireChangeState.Reverted, "done"),
            new ChangeRecord("b:5", "e-kept", WireChangeState.Kept, "kept"),
        };
        var engine = new SimulatedEngineClient([], history, new Dictionary<string, UndoOutcome>());
        var vm = new ChangesViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), engine));
        await vm.LoadAsync();

        Assert.Equal(6, vm.Rows.Count);
        Assert.True(vm.Rows[0].CanUndo);  // Verified
        Assert.True(vm.Rows[1].CanUndo);  // Conflict
        Assert.False(vm.Rows[2].CanUndo); // Applied (fix!)
        Assert.False(vm.Rows[3].CanUndo); // Applying
        Assert.False(vm.Rows[4].CanUndo); // Reverted
        Assert.False(vm.Rows[5].CanUndo); // Kept
    }

    // ---- E6 / L8: Revert Everything UI preview, confirmation, and partial-failure reporting ----

    [Fact]
    public async Task E6_L8_history_revert_all_requires_preview_and_confirmation_and_reports_partial_outcomes()
    {
        // Drive the real live RequestHandler over IPC (FakeEngineHost) so both UI gating and real newest-first RevertAll are verified!
        using var host = new Revifox.App.Tests.Engine.FakeEngineHost(dryRun: false, validated: true);
        using var client = host.NewClient();
        var plan = await client.PlanAsync("p-rev", [Revifox.App.Tests.Engine.FakeEngineHost.StartupEntry, Revifox.App.Tests.Engine.FakeEngineHost.ServiceEntry],
            [Revifox.App.Tests.Engine.FakeEngineHost.StartupEntry, Revifox.App.Tests.Engine.FakeEngineHost.ServiceEntry], Ct);
        var digests = plan.Entries.Select(e => new EntryDigest { EntryId = e.EntryId, Digest = e.Digest! }).ToList();
        _ = await client.ApplyAsync("a-rev", digests, [Revifox.App.Tests.Engine.FakeEngineHost.StartupEntry, Revifox.App.Tests.Engine.FakeEngineHost.ServiceEntry], [], Ct);

        // Simulate external drift on the service (neither original Manual nor applied Disabled) so RevertAll gets 1 Restored + 1 Conflict (partial outcome)!
        host.World.SeedService("foo-svc", Revifox.Catalog.ServiceStartType.Automatic);

        var revert = new RevertAllViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), client), () => Task.CompletedTask);

        Assert.True(revert.CanRevertAll);
        Assert.False(revert.ExecuteRevertAllCommand.CanExecute(null));

        await revert.PreviewRevertAllAsync();
        Assert.True(revert.HasRevertPreview);
        Assert.Equal(2, revert.RevertItems.Count);
        Assert.All(revert.RevertItems, row => Assert.Equal(row.SummaryLine, row.ToString()));   // the name a screen reader reads for the row
        Assert.False(revert.ExecuteRevertAllCommand.CanExecute(null)); // Still needs confirmation checkbox!

        revert.ConfirmRevertAll = true;
        Assert.True(revert.ExecuteRevertAllCommand.CanExecute(null));
        await revert.ExecuteRevertAllAsync();
        Assert.True(revert.HasRevertStatus);
        Assert.Contains("skipped or unresolved", revert.RevertStatus, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("1", revert.RevertSummary); // Reports 1 restored + 1 skipped/conflict honestly!
    }

    // ---- E7: GitHub Release Update System ----

    [Fact]
    public void E7_semver_ordering_follows_semver_2_rules()
    {
        Assert.True(SemanticVersion.TryParse("v1.0.1", out var v101));
        Assert.True(SemanticVersion.TryParse("1.0.0", out var v100));
        Assert.True(SemanticVersion.TryParse("1.0.1-rc.1", out var rc1));
        Assert.True(SemanticVersion.TryParse("1.0.1-rc.2", out var rc2));
        Assert.True(SemanticVersion.TryParse("1.0.1-rc.10", out var rc10));
        Assert.True(SemanticVersion.TryParse("1.0.1+abc123", out var withBuild));

        Assert.True(v101!.CompareTo(v100) > 0);
        Assert.True(v101.CompareTo(rc1) > 0);
        Assert.True(rc2!.CompareTo(rc1) > 0);
        Assert.True(rc10!.CompareTo(rc2) > 0);
        Assert.Equal(0, v101.CompareTo(withBuild));
    }

    [Fact]
    public async Task E7_updater_handles_channels_downgrades_corrupt_hashes_bad_signatures_rate_limits_and_offline()
    {
        var msiBytes = "FAKE-MSI-1.1.0-BYTES"u8.ToArray();
        var goodSha = Convert.ToHexString(SHA256.HashData(msiBytes)).ToLowerInvariant();
        var sumsText = $"{goodSha}  Revifox-1.1.0-x64.msi\n";
        var releasesJson = JsonSerializer.Serialize(new[]
        {
            new GitHubReleaseDto
            {
                TagName = "v1.2.0-rc.1",
                Name = "Revifox 1.2.0 RC1",
                Body = "Pre-release notes",
                Prerelease = true,
                Assets =
                [
                    new GitHubReleaseAssetDto { Name = "Revifox-1.2.0-rc.1-x64.msi", Size = msiBytes.Length, BrowserDownloadUrl = "https://github.com/BlackkCore/Revifox/releases/download/v1.2.0-rc.1/Revifox-1.2.0-rc.1-x64.msi" },
                    new GitHubReleaseAssetDto { Name = "SHA256SUMS.txt", Size = sumsText.Length, BrowserDownloadUrl = "https://github.com/BlackkCore/Revifox/releases/download/v1.2.0-rc.1/SHA256SUMS.txt" },
                ],
            },
            new GitHubReleaseDto
            {
                TagName = "v1.1.0",
                Name = "Revifox 1.1.0",
                Body = "Stable release notes",
                Prerelease = false,
                Assets =
                [
                    new GitHubReleaseAssetDto { Name = "Revifox-1.1.0-x64.msi", Size = msiBytes.Length, BrowserDownloadUrl = "https://github.com/BlackkCore/Revifox/releases/download/v1.1.0/Revifox-1.1.0-x64.msi" },
                    new GitHubReleaseAssetDto { Name = "SHA256SUMS.txt", Size = sumsText.Length, BrowserDownloadUrl = "https://github.com/BlackkCore/Revifox/releases/download/v1.1.0/SHA256SUMS.txt" },
                ],
            },
        });

        var downloadDir = Path.Combine(Path.GetTempPath(), "revifox-e7-" + Guid.NewGuid().ToString("N"));
        try
        {
            // 1. Unconfigured repo stays inactive
            var emptyFiles = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
            var unconfigured = new GitHubReleaseUpdater("", "1.0.1", new FakeTransport(new GitHubApiResponse(200, releasesJson), emptyFiles), new FakeSig(true), new FakeMsi("1.1.0", AppUpdateManager.DefaultUpgradeCode), downloadDir, "x64");
            Assert.Equal(GitHubUpdateCheckStatus.NotConfigured, (await unconfigured.CheckForUpdatesAsync(false, Ct)).Status);

            // 2. Stable channel picks 1.1.0 (skips 1.2.0-rc.1); prerelease opt-in picks 1.2.0-rc.1
            var files = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase)
            {
                ["https://github.com/BlackkCore/Revifox/releases/download/v1.1.0/Revifox-1.1.0-x64.msi"] = msiBytes,
                ["https://github.com/BlackkCore/Revifox/releases/download/v1.1.0/SHA256SUMS.txt"] = Encoding.UTF8.GetBytes(sumsText),
            };
            var transport = new FakeTransport(new GitHubApiResponse(200, releasesJson), files);
            var updater = new GitHubReleaseUpdater("https://github.com/BlackkCore/Revifox", "1.0.1", transport, new FakeSig(true), new FakeMsi("1.1.0", AppUpdateManager.DefaultUpgradeCode), downloadDir, "x64");

            var stableCheck = await updater.CheckForUpdatesAsync(includePrereleases: false, Ct);
            Assert.Equal(GitHubUpdateCheckStatus.UpdateAvailable, stableCheck.Status);
            Assert.Equal("1.1.0", stableCheck.Available!.Version.ToString());

            var preCheck = await updater.CheckForUpdatesAsync(includePrereleases: true, Ct);
            Assert.Equal(GitHubUpdateCheckStatus.UpdateAvailable, preCheck.Status);
            Assert.Equal("1.2.0-rc.1", preCheck.Available!.Version.ToString());

            // 3. Valid download + SHA-256 + Authenticode + MSI UpgradeCode/ProductVersion passes
            var verified = await updater.DownloadAndVerifyAsync(stableCheck.Available, Ct);
            Assert.Equal(GitHubDownloadVerifyStatus.ReadyToInstall, verified.Status);
            Assert.True(File.Exists(verified.VerifiedMsiPath));

            // 4. Corrupted download rejected by SHA-256 and temp file deleted
            var corruptFiles = new Dictionary<string, byte[]>(files)
            {
                ["https://github.com/BlackkCore/Revifox/releases/download/v1.1.0/Revifox-1.1.0-x64.msi"] = "TAMPERED"u8.ToArray(),
            };
            var corruptUpdater = new GitHubReleaseUpdater("https://github.com/BlackkCore/Revifox", "1.0.1", new FakeTransport(new GitHubApiResponse(200, releasesJson), corruptFiles), new FakeSig(true), new FakeMsi("1.1.0", AppUpdateManager.DefaultUpgradeCode), downloadDir, "x64");
            var corruptRes = await corruptUpdater.DownloadAndVerifyAsync(stableCheck.Available, Ct);
            Assert.Equal(GitHubDownloadVerifyStatus.RejectedHashMismatch, corruptRes.Status);

            // 5. Invalid Authenticode signature rejected
            var badSigUpdater = new GitHubReleaseUpdater("https://github.com/BlackkCore/Revifox", "1.0.1", transport, new FakeSig(false), new FakeMsi("1.1.0", AppUpdateManager.DefaultUpgradeCode), downloadDir, "x64");
            var badSigRes = await badSigUpdater.DownloadAndVerifyAsync(stableCheck.Available, Ct);
            Assert.Equal(GitHubDownloadVerifyStatus.RejectedBadSignature, badSigRes.Status);

            // 6. Wrong MSI UpgradeCode rejected
            var badMsiUpdater = new GitHubReleaseUpdater("https://github.com/BlackkCore/Revifox", "1.0.1", transport, new FakeSig(true), new FakeMsi("1.1.0", "{00000000-0000-0000-0000-000000000000}"), downloadDir, "x64");
            var badMsiRes = await badMsiUpdater.DownloadAndVerifyAsync(stableCheck.Available, Ct);
            Assert.Equal(GitHubDownloadVerifyStatus.RejectedInvalidMsi, badMsiRes.Status);

            // 7. Downgrade / same version rejected
            var newerCurrent = new GitHubReleaseUpdater("https://github.com/BlackkCore/Revifox", "1.1.0", transport, new FakeSig(true), new FakeMsi("1.1.0", AppUpdateManager.DefaultUpgradeCode), downloadDir, "x64");
            Assert.Equal(GitHubUpdateCheckStatus.UpToDate, (await newerCurrent.CheckForUpdatesAsync(false, Ct)).Status);
            Assert.Equal(GitHubDownloadVerifyStatus.RejectedDowngrade, (await newerCurrent.DownloadAndVerifyAsync(stableCheck.Available, Ct)).Status);

            // 8. Rate-limit (403) and offline failure handled cleanly
            var rateLimited = new GitHubReleaseUpdater("https://github.com/BlackkCore/Revifox", "1.0.1", new FakeTransport(new GitHubApiResponse(403, null, DateTimeOffset.UtcNow.AddMinutes(30)), emptyFiles), new FakeSig(true), new FakeMsi("1.1.0", AppUpdateManager.DefaultUpgradeCode), downloadDir, "x64");
            Assert.Equal(GitHubUpdateCheckStatus.RateLimited, (await rateLimited.CheckForUpdatesAsync(false, Ct)).Status);

            var offline = new GitHubReleaseUpdater("https://github.com/BlackkCore/Revifox", "1.0.1", new ThrowingTransport(), new FakeSig(true), new FakeMsi("1.1.0", AppUpdateManager.DefaultUpgradeCode), downloadDir, "x64");
            Assert.Equal(GitHubUpdateCheckStatus.OfflineOrNetworkError, (await offline.CheckForUpdatesAsync(false, Ct)).Status);
        }
        finally
        {
            if (Directory.Exists(downloadDir)) Directory.Delete(downloadDir, recursive: true);
        }
    }

    [Fact]
    public void E7_the_shipped_build_checks_the_official_repository_on_the_stable_channel()
    {
        Assert.Equal("https://github.com/BlackkCore/Revifox", Branding.GitHubRepositoryUrl);
        Assert.True(new LiveGitHubAppUpdateService().IsConfigured);
        Assert.True(GitHubReleaseUpdater.TryBuildReleasesApiUri(Branding.GitHubRepositoryUrl, out var api));
        Assert.Equal("https://api.github.com/repos/BlackkCore/Revifox/releases?per_page=20", api!.AbsoluteUri);
        Assert.True(new AppSettings().AutoCheckUpdates);
        Assert.False(new AppSettings().IncludePrereleases);
    }

    // ---- E1: publisher thumbprint parity between UI updater and Engine host ----

    [Fact]
    public void E1_branding_and_engine_host_pin_the_exact_same_publisher_thumbprints()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln"))) dir = dir.Parent;
        var hostTrust = File.ReadAllText(Path.Combine(dir!.FullName, "src", "Revifox.Engine.Host", "EngineHostTrustConfig.cs"));
        foreach (var pin in Branding.ProductionPublisherThumbprints)
            Assert.Contains(pin, hostTrust, StringComparison.OrdinalIgnoreCase);
        Assert.NotEmpty(Branding.ProductionPublisherThumbprints);
    }

    private sealed class FakeTransport(GitHubApiResponse apiResponse, IDictionary<string, byte[]> downloads) : IGitHubReleaseTransport
    {
        public Task<GitHubApiResponse> FetchReleasesAsync(Uri apiUri, CancellationToken ct) => Task.FromResult(apiResponse);
        public Task<byte[]> DownloadBytesAsync(Uri url, long maxBytes, CancellationToken ct) =>
            downloads.TryGetValue(url.AbsoluteUri, out var bytes) ? Task.FromResult(bytes) : throw new InvalidOperationException("Not found: " + url);
    }

    private sealed class ThrowingTransport : IGitHubReleaseTransport
    {
        public Task<GitHubApiResponse> FetchReleasesAsync(Uri apiUri, CancellationToken ct) => throw new System.Net.Http.HttpRequestException("Offline");
        public Task<byte[]> DownloadBytesAsync(Uri url, long maxBytes, CancellationToken ct) => throw new System.Net.Http.HttpRequestException("Offline");
    }

    private sealed class FakeSig(bool ok) : ISignatureVerifier
    {
        public bool IsSignedByUs(string executablePath) => ok;
    }

    [Fact]
    public async Task Updater_requires_checksums_and_binds_the_installers_full_version()
    {
        var msi = "FAKE-MSI-1.1.0"u8.ToArray();
        var name = "Revifox-1.1.0-x64.msi";
        var msiUrl = "https://github.com/BlackkCore/Revifox/releases/download/v1.1.0/" + name;
        var sumsUrl = "https://github.com/BlackkCore/Revifox/releases/download/v1.1.0/SHA256SUMS.txt";
        var files = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase)
        {
            [msiUrl] = msi,
            [sumsUrl] = Encoding.UTF8.GetBytes($"{Convert.ToHexString(SHA256.HashData(msi))}  {name}\n"),
        };
        Assert.True(SemanticVersion.TryParse("1.1.0", out var v110));
        var release = new AvailableReleaseInfo(v110!, "v1.1.0", "Revifox 1.1.0", "", false, null, name, msiUrl, msi.Length, sumsUrl, null);
        var dir = Path.Combine(Path.GetTempPath(), "revifox-sums-" + Guid.NewGuid().ToString("N"));
        GitHubReleaseUpdater Updater(string? msiSemVer) => new("https://github.com/BlackkCore/Revifox", "1.1.0-rc.1", new FakeTransport(new GitHubApiResponse(200, "[]"), files), new FakeSig(true), new FakeMsi("1.1.0", AppUpdateManager.DefaultUpgradeCode, msiSemVer), dir, "x64");
        try
        {
            Assert.Equal(GitHubDownloadVerifyStatus.ReadyToInstall, (await Updater("1.1.0").DownloadAndVerifyAsync(release, Ct)).Status);
            Assert.Equal(GitHubDownloadVerifyStatus.RejectedHashMismatch, (await Updater("1.1.0").DownloadAndVerifyAsync(release with { ChecksumsDownloadUrl = null }, Ct)).Status);
            // An older build of the same numeric version offered under the newer tag.
            Assert.Equal(GitHubDownloadVerifyStatus.RejectedDowngrade, (await Updater("1.1.0-rc.1").DownloadAndVerifyAsync(release, Ct)).Status);
            Assert.Equal(GitHubDownloadVerifyStatus.RejectedDowngrade, (await Updater(null).DownloadAndVerifyAsync(release, Ct)).Status);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    private sealed class FakeMsi(string version, string upgradeCode, string? semVer = "same") : IMsiPackageInspector
    {
        public bool TryReadMetadata(string msiPath, out MsiPackageMetadata? metadata, out string error)
        {
            metadata = new MsiPackageMetadata(version, upgradeCode, "Revifox", semVer == "same" ? version : semVer);
            error = "";
            return true;
        }
    }
}
