using Revifox.WinGet;

namespace Revifox.WinGet.Tests;

public sealed class WinGetLifecycleManagerTests
{
    private const string ValidSha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string DriftedSha = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    private static string ShowOutput(string id, string version, string publisher, string sha, string scope = "user") =>
        $"""
        Found Sample App [{id}]
        Version: {version}
        Publisher: {publisher}
        Installer:
          Installer Type: inno
          Scope: {scope}
          Installer SHA256: {sha}
        """;

    [Fact]
    public async Task T_APP_03M_revalidates_metadata_and_blocks_drift_hash_mismatch_unverified_source_injection_and_unaccepted_agreements()
    {
        var calls = new List<string>();
        var runner = new StubRunner(args =>
        {
            calls.Add(string.Join(" ", args));
            if (args[0] == "show")
                return new WinGetProcessResult(true, 0, ShowOutput("Vendor.Tool", "2.0.0", "Vendor Inc", DriftedSha), false);
            return new WinGetProcessResult(true, 0, "", false);
        });

        var mgr = new WinGetLifecycleManager(runner);
        var validBinding = new WinGetAuthorizedBinding(
            WinGetLifecycleAction.Install, "winget", "Vendor.Tool", "2.0.0", "Vendor Inc", ValidSha,
            WinGetInstallScope.User, SourceAgreementAccepted: true, PackageAgreementAccepted: true);

        // SHA-256 drift between approval and dispatch -> BlockedDriftOrIntegrity, zero install dispatch.
        var drifted = await mgr.ExecuteAsync(validBinding, TestContext.Current.CancellationToken);
        Assert.Equal(WinGetLifecycleStatus.BlockedDriftOrIntegrity, drifted.Status);
        Assert.DoesNotContain(calls, c => c.StartsWith("install", StringComparison.Ordinal));

        // Unverified source -> blocked before any process call.
        var badSource = await mgr.ExecuteAsync(validBinding with { SourceName = "unofficial-repo" }, TestContext.Current.CancellationToken);
        Assert.Equal(WinGetLifecycleStatus.BlockedUnverifiedSource, badSource.Status);

        // Argument injection in PackageId -> blocked.
        var injected = await mgr.ExecuteAsync(validBinding with { PackageId = "Vendor.Tool --override /evil" }, TestContext.Current.CancellationToken);
        Assert.Equal(WinGetLifecycleStatus.BlockedInvalidArgument, injected.Status);

        // Unaccepted agreements -> blocked (never silently accepted).
        var noAgree = await mgr.ExecuteAsync(validBinding with { PackageAgreementAccepted = false }, TestContext.Current.CancellationToken);
        Assert.Equal(WinGetLifecycleStatus.BlockedAgreementRequired, noAgree.Status);
    }

    [Theory]
    [InlineData(unchecked((int)0x8A150011), WinGetLifecycleStatus.BlockedDriftOrIntegrity)]
    [InlineData(unchecked((int)0x8A15002B), WinGetLifecycleStatus.Failed)]
    [InlineData(unchecked((int)0x8A15004A), WinGetLifecycleStatus.Failed)]
    [InlineData(unchecked((int)0x8A150109), WinGetLifecycleStatus.SucceededRebootRequired)]
    public async Task Lifecycle_distinguishes_provider_integrity_and_reboot_outcomes(int exitCode, WinGetLifecycleStatus expected)
    {
        var runner = new StubRunner(args => args[0] == "show"
            ? new WinGetProcessResult(true, 0, ShowOutput("Vendor.Tool", "2.0.0", "Vendor Inc", ValidSha), false)
            : new WinGetProcessResult(true, exitCode, "", false));
        var binding = new WinGetAuthorizedBinding(
            WinGetLifecycleAction.Install, "winget", "Vendor.Tool", "2.0.0", "Vendor Inc",
            ValidSha, WinGetInstallScope.User, true, true);

        var result = await new WinGetLifecycleManager(runner).ExecuteAsync(binding, TestContext.Current.CancellationToken);

        Assert.Equal(expected, result.Status);
    }

    [Fact]
    public async Task T_APP_03M_batch_executes_reconciles_inventory_handles_reboot_and_exposes_selective_retry()
    {
        var runner = new StubRunner(args =>
        {
            if (args[0] == "show")
                return new WinGetProcessResult(true, 0, ShowOutput(args[2], "2.0.0", "Vendor Inc", ValidSha), false);
            if (args[0] == "upgrade" && args.Contains("--id"))
                return new WinGetProcessResult(true, 3010, "Reboot required", false);
            if (args[0] == "upgrade")
                return new WinGetProcessResult(true, 0, "No applicable update found.\n", false);
            if (args[0] == "uninstall")
                return new WinGetProcessResult(true, 1, "Network offline. A reboot will not resolve this failure.", false);
            if (args[0] == "export")
            {
                var outIdx = args.ToList().IndexOf("-o");
                if (outIdx >= 0 && outIdx + 1 < args.Count)
                    File.WriteAllText(args[outIdx + 1], """{"Sources":[{"Packages":[{"PackageIdentifier":"Vendor.Tool","Version":"2.0.0"}]}]}""");
                return new WinGetProcessResult(true, 0, "", false);
            }
            return new WinGetProcessResult(true, 0, "", false);
        });

        var mgr = new WinGetLifecycleManager(runner);
        var items = new[]
        {
            new WinGetAuthorizedBinding(WinGetLifecycleAction.Update, "winget", "Vendor.Tool", "2.0.0", "Vendor Inc", ValidSha, WinGetInstallScope.User, true, true),
            new WinGetAuthorizedBinding(WinGetLifecycleAction.Uninstall, "winget", "Vendor.Old", "1.0.0", "Vendor Inc", null, WinGetInstallScope.User, true, true),
            new WinGetAuthorizedBinding(WinGetLifecycleAction.Install, "winget", "Vendor.Missing", "2.0.0", "Vendor Inc", ValidSha, WinGetInstallScope.User, true, true),
        };

        var batch = await mgr.ExecuteBatchAsync(items, progress: null, TestContext.Current.CancellationToken);
        Assert.False(batch.Cancelled);
        Assert.Equal(3, batch.Items.Count);
        Assert.Equal(WinGetLifecycleStatus.SucceededRebootRequired, batch.Items[0].Status);
        Assert.True(batch.Items[0].Reconciled);
        Assert.Equal(WinGetLifecycleStatus.Offline, batch.Items[1].Status);
        Assert.Equal(WinGetLifecycleStatus.Succeeded, batch.Items[2].Status);
        Assert.False(batch.Items[2].Reconciled);
        Assert.Single(batch.RetryableFailures);
        Assert.Equal("Vendor.Old", batch.RetryableFailures[0].PackageId);
    }

    [Fact]
    public async Task Desktop_runner_refuses_lifecycle_arguments_before_resolving_the_alias()
    {
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        var runner = new WinGetProcessRunner();
        foreach (var verb in new[] { "install", "upgrade", "uninstall" })
        {
            var result = await runner.RunAsync([verb, "--id", "Vendor.Tool"], TimeSpan.Zero, cancelled.Token);
            Assert.False(result.Launched);
            Assert.Equal(-1, result.ExitCode);
        }
    }

    private sealed class StubRunner(Func<IReadOnlyList<string>, WinGetProcessResult> handler) : IWinGetProcessRunner
    {
        public Task<WinGetProcessResult> RunAsync(IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct) =>
            Task.FromResult(args[0] == "source"
                ? new WinGetProcessResult(true, 0, "Name    Argument\n-------------------\nwinget  https://cdn.winget.microsoft.com/cache\n", false)
                : handler(args));
    }
}
