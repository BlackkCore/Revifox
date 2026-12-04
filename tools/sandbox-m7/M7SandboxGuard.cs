using System.Security.Principal;
using Microsoft.Win32;
using Revifox.Core;
using Revifox.Windows;

namespace Revifox.M7SandboxLab;

public sealed record M7SandboxGuardResult(
    bool IsInsideWindowsSandbox,
    bool TokenAccountIsWdag,
    bool ContainerTypePresent,
    long? ContainerTypeValue,
    bool CExecSvcPresent,
    bool SandboxMountPathMatch,
    IReadOnlyList<string> FailedChecks);

/// <summary>
/// Fail-closed 4-signal Windows Sandbox boundary guard for M7 end-to-end packaging &amp; installer verification (D1).
/// Exits immediately with exit code 4 if ever invoked on a host OS.
/// </summary>
public static class M7SandboxGuard
{
    public const string ExpectedAccountName = "WDAGUtilityAccount";
    public const string ExpectedSystemAccountName = "SYSTEM";
    public const string ExpectedMountPath = @"C:\RevifoxM7Lab\";

    public static M7SandboxGuardResult Evaluate()
    {
        var tokenName = ReadTokenNameSafe();
        var sep = tokenName?.LastIndexOf('\\') ?? -1;
        var accountSegment = tokenName is null ? null : (sep >= 0 ? tokenName[(sep + 1)..] : tokenName);
        var tokenIsSandboxPrincipal = string.Equals(accountSegment, ExpectedAccountName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(accountSegment, ExpectedSystemAccountName, StringComparison.OrdinalIgnoreCase);

        var reg = new WindowsRegistryReader();
        var containerType = reg.ReadNumber(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Control", "ContainerType");
        var containerTypePresent = containerType.Status == SourceStatus.Ok && containerType.Data is > 0;

        var cexec = reg.ValueNames(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Services\cexecsvc");
        var cexecPresent = cexec.Status == SourceStatus.Ok;

        var mountMatch = MatchesExpectedMount(AppContext.BaseDirectory);

        var failed = new List<string>();
        if (!tokenIsSandboxPrincipal) failed.Add("OS process token user is neither WDAGUtilityAccount nor Sandbox SYSTEM");
        if (!containerTypePresent) failed.Add("HKLM\\SYSTEM\\CurrentControlSet\\Control\\ContainerType is absent or not > 0");
        if (!cexecPresent) failed.Add("HKLM\\SYSTEM\\CurrentControlSet\\Services\\cexecsvc is absent or unreadable");
        if (!mountMatch) failed.Add($"Executable directory is not the read-only Sandbox mount ({ExpectedMountPath})");

        return new M7SandboxGuardResult(
            IsInsideWindowsSandbox: failed.Count == 0,
            TokenAccountIsWdag: tokenIsSandboxPrincipal,
            ContainerTypePresent: containerTypePresent,
            ContainerTypeValue: containerTypePresent ? containerType.Data : null,
            CExecSvcPresent: cexecPresent,
            SandboxMountPathMatch: mountMatch,
            FailedChecks: failed);
    }

    private static string? ReadTokenNameSafe()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.Name;
        }
        catch { return null; }
    }

    private static bool MatchesExpectedMount(string? dir)
    {
        if (string.IsNullOrWhiteSpace(dir)) return false;
        try
        {
            var full = Path.GetFullPath(dir);
            if (!full.EndsWith(Path.DirectorySeparatorChar)) full += Path.DirectorySeparatorChar;
            return string.Equals(full, ExpectedMountPath, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }
}
