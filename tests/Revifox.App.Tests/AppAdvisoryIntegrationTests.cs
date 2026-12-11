using System.IO;
using Revifox.App.Data;
using Revifox.WinGet;

namespace Revifox.App.Tests;

public sealed class AppAdvisoryIntegrationTests
{
    [Theory]
    [InlineData(WinGetLifecycleAction.Install, WinGetInstallScope.User)]
    [InlineData(WinGetLifecycleAction.Update, WinGetInstallScope.Machine)]
    [InlineData(WinGetLifecycleAction.Uninstall, WinGetInstallScope.User)]
    public async Task T_APP_03M_LiveAppData_requires_provider_admission_before_any_dispatch(
        WinGetLifecycleAction action, WinGetInstallScope scope)
    {
        var dbPath = Path.Combine(Path.GetTempPath(), "revifox-p5-" + Guid.NewGuid().ToString("N") + ".db");
        IAppData data = new LiveAppData(dbPath) { WinGetRunnerOverride = new UnexpectedWinGetRunner() };
        var binding = new WinGetAuthorizedBinding(
            action, "winget", "Vendor.Tool", "3.1.0", "Vendor Inc", new string('a', 64), scope,
            SourceAgreementAccepted: true, PackageAgreementAccepted: true);

        var batch = await data.ExecuteWinGetBatchAsync([binding], ct: TestContext.Current.CancellationToken);

        var item = Assert.Single(batch.Items);
        Assert.Equal(WinGetLifecycleStatus.BlockedProviderAdmission, item.Status);
        Assert.Equal(action, item.Action);
        Assert.False(item.Reconciled);
        Assert.Null(batch.ReconciledInventory);
        Assert.Equal(WinGetStatus.NotChecked, data.LoadWinGet().Status);
    }

    private sealed class UnexpectedWinGetRunner : IWinGetProcessRunner
    {
        public Task<WinGetProcessResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct) =>
            throw new InvalidOperationException("Results must be blocked before starting any WinGet process.");
    }
}
