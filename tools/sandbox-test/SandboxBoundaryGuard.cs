using System.Security.Principal;
using Microsoft.Win32;
using Revifox.Core;
using Revifox.Windows;

namespace Revifox.SandboxTest;

public sealed record SandboxBoundaryResult(
    bool IsInsideWindowsSandbox,
    bool TokenAccountIsWdag,
    bool ContainerTypePresent,
    long? ContainerTypeValue,
    bool CExecSvcPresent,
    bool SandboxMountPathMatch,
    IReadOnlyList<string> FailedChecks);

/// <summary>
/// Fail-closed Windows Sandbox boundary guard. All four independent OS/mount checks must hold
/// before the Sandbox-only validation path is permitted to run:
/// <list type="number">
///   <item>OS process token account name equals <c>WDAGUtilityAccount</c> (read from the token, never from environment variables).</item>
///   <item><c>HKLM\SYSTEM\CurrentControlSet\Control\ContainerType</c> exists as a positive number.</item>
///   <item><c>HKLM\SYSTEM\CurrentControlSet\Services\cexecsvc</c> exists.</item>
///   <item>Executable directory matches the read-only <c>.wsb</c> mount path <c>C:\RevifoxSandboxTest\</c>.</item>
/// </list>
/// Never records or echoes the host account name or host profile path.
/// </summary>
public static class SandboxBoundaryGuard
{
    public const string ExpectedAccountName = "WDAGUtilityAccount";
    public const string ExpectedMountPath = @"C:\RevifoxSandboxTest\";

    public static SandboxBoundaryResult Evaluate(
        Func<string?>? getTokenUserName = null,
        IRegistryReader? registry = null,
        string? baseDirectory = null)
    {
        var tokenName = ReadTokenNameSafe(getTokenUserName ?? DefaultTokenUserName);
        var accountSegment = ExtractAccountName(tokenName);
        var tokenIsWdag = string.Equals(accountSegment, ExpectedAccountName, StringComparison.OrdinalIgnoreCase);

        var reg = registry ?? new WindowsRegistryReader();
        var containerType = reg.ReadNumber(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Control", "ContainerType");
        var containerTypePresent = containerType.Status == SourceStatus.Ok && containerType.Data is > 0;

        var cexec = reg.ValueNames(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Services\cexecsvc");
        var cexecPresent = cexec.Status == SourceStatus.Ok;

        var mountMatch = MatchesExpectedMount(baseDirectory ?? AppContext.BaseDirectory);

        var failed = new List<string>();
        if (!tokenIsWdag) failed.Add("OS process token user is not WDAGUtilityAccount");
        if (!containerTypePresent) failed.Add("HKLM\\SYSTEM\\CurrentControlSet\\Control\\ContainerType is absent or not > 0");
        if (!cexecPresent) failed.Add("HKLM\\SYSTEM\\CurrentControlSet\\Services\\cexecsvc is absent or unreadable");
        if (!mountMatch) failed.Add($"Executable directory is not the read-only Sandbox mount ({ExpectedMountPath})");

        return new SandboxBoundaryResult(
            IsInsideWindowsSandbox: failed.Count == 0,
            TokenAccountIsWdag: tokenIsWdag,
            ContainerTypePresent: containerTypePresent,
            ContainerTypeValue: containerTypePresent ? containerType.Data : null,
            CExecSvcPresent: cexecPresent,
            SandboxMountPathMatch: mountMatch,
            FailedChecks: failed);
    }

    private static string? DefaultTokenUserName()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.Name;
    }

    private static string? ReadTokenNameSafe(Func<string?> getter)
    {
        try { return getter(); }
        catch { return null; }
    }

    private static string? ExtractAccountName(string? domainAndAccount)
    {
        if (string.IsNullOrWhiteSpace(domainAndAccount)) return null;
        var sep = domainAndAccount.LastIndexOf('\\');
        return sep >= 0 ? domainAndAccount[(sep + 1)..] : domainAndAccount;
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
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }
}
