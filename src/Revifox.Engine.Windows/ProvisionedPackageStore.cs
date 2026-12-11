using System.Diagnostics;
using System.Text.RegularExpressions;
using Revifox.Core.Apps;

namespace Revifox.Engine.Windows;

public sealed record ProvisionedPackageRecord(string DisplayName, string Version, string PackageName);

public sealed record ProvisionedRemovalResult(
    bool Succeeded,
    bool RebootRequired,
    bool ReconciledAbsent,
    bool Cancelled,
    int ExitCode,
    string PackageName,
    AppRecoveryClassification Recovery,
    string Detail = "");

public interface IProvisionedPackageStore
{
    IReadOnlyList<ProvisionedPackageRecord> ListProvisioned(CancellationToken cancellationToken = default);
    ProvisionedRemovalResult RemoveProvisioned(string expectedPackageName, bool policyControlled, bool servicingPending, CancellationToken cancellationToken = default);
}

/// <summary>
/// Windows provisioned AppX package store invoking strictly <c>%SystemRoot%\System32\dism.exe</c>
/// with <see cref="ProcessStartInfo.ArgumentList"/> (no shell). Distinguishes provisioned packages from
/// per-user registrations, protects system/framework/hardware/accessibility packages, checks servicing/policy
/// preconditions, and reconciles provisioning inventory after execution.
/// </summary>
public sealed partial class WindowsProvisionedPackageStore : IProvisionedPackageStore
{
    private const int ErrorSuccessRebootRequired = 3010;

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._~-]{2,180}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafeProvisionedName();

    private readonly Func<IReadOnlyList<string>, CancellationToken, (int ExitCode, string StdOut, string StdErr, bool Cancelled)> _dismRunner;

    public WindowsProvisionedPackageStore(
        Func<IReadOnlyList<string>, CancellationToken, (int ExitCode, string StdOut, string StdErr, bool Cancelled)>? dismRunner = null)
    {
        _dismRunner = dismRunner ?? RunDism;
    }

    public IReadOnlyList<ProvisionedPackageRecord> ListProvisioned(CancellationToken cancellationToken = default)
        => ReadInventory(cancellationToken) ?? throw new InvalidOperationException("Provisioned package inventory could not be read.");

    private IReadOnlyList<ProvisionedPackageRecord>? ReadInventory(CancellationToken ct)
    {
        if (ct.IsCancellationRequested) return null;
        var (exit, stdout, _, cancelled) = _dismRunner(["/Online", "/English", "/Get-ProvisionedAppxPackages"], ct);
        if (cancelled || exit != 0 || !stdout.TrimEnd().EndsWith("The operation completed successfully.", StringComparison.Ordinal))
            return null;
        return ParseDismProvisionedList(stdout);
    }

    public ProvisionedRemovalResult RemoveProvisioned(
        string expectedPackageName,
        bool policyControlled,
        bool servicingPending,
        CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
            return new(false, false, false, true, -1, expectedPackageName ?? "", AppRecoveryClassification.ReinstallUnavailableOrUnknown, "Cancelled before execution.");

        if (string.IsNullOrWhiteSpace(expectedPackageName) || !SafeProvisionedName().IsMatch(expectedPackageName))
            return new(false, false, false, false, -1, expectedPackageName ?? "", AppRecoveryClassification.ReinstallUnavailableOrUnknown, "Invalid provisioned package name.");

        if (WindowsAppPackageStore.IsProtectedPackage(expectedPackageName))
            return new(false, false, false, false, -1, expectedPackageName, AppRecoveryClassification.ReinstallUnavailableOrUnknown, "Protected framework, system, security, accessibility, or hardware package refused.");

        if (policyControlled)
            return new(false, false, false, false, -1, expectedPackageName, AppRecoveryClassification.ReinstallUnavailableOrUnknown, "Blocked by organizational policy.");

        if (servicingPending)
            return new(false, false, false, false, -1, expectedPackageName, AppRecoveryClassification.ReinstallUnavailableOrUnknown, "Blocked: Windows servicing or reboot is pending.");

        var before = ReadInventory(cancellationToken);
        if (before is null)
            return new(false, false, false, cancellationToken.IsCancellationRequested, -1, expectedPackageName,
                AppRecoveryClassification.ReinstallUnavailableOrUnknown, "Provisioned inventory could not be verified. No removal was dispatched.");
        if (!before.Any(p => string.Equals(p.PackageName, expectedPackageName, StringComparison.Ordinal)))
            return new(false, false, true, false, 0, expectedPackageName, AppRecoveryClassification.ReinstallUnavailableOrUnknown, "Provisioned package is not present (identity mismatch or already removed).");

        var (exit, _, stderr, cancelled) = _dismRunner(["/Online", "/Remove-ProvisionedAppxPackage", $"/PackageName:{expectedPackageName}"], cancellationToken);
        if (cancelled)
            return new(false, false, false, true, exit, expectedPackageName, AppRecoveryClassification.ReinstallUnavailableOrUnknown, "Cancelled during DISM deprovisioning.");

        var ok = exit is 0 or ErrorSuccessRebootRequired;
        var after = ok ? ReadInventory(cancellationToken) : null;
        var reconciledAbsent = after is not null && !after.Any(p => string.Equals(p.PackageName, expectedPackageName, StringComparison.Ordinal));

        return new(
            Succeeded: ok,
            RebootRequired: exit == ErrorSuccessRebootRequired,
            ReconciledAbsent: reconciledAbsent,
            Cancelled: false,
            ExitCode: exit,
            PackageName: expectedPackageName,
            Recovery: AppRecoveryClassification.ReinstallUnavailableOrUnknown,
            Detail: ok ? (reconciledAbsent ? "Deprovisioned and reconciled absent." : "DISM succeeded. Package absence has not been verified.") : stderr.Trim());
    }

    internal static IReadOnlyList<ProvisionedPackageRecord> ParseDismProvisionedList(string output)
    {
        var results = new List<ProvisionedPackageRecord>();
        string? display = null, version = null, pkgName = null;

        void Flush()
        {
            if (!string.IsNullOrWhiteSpace(pkgName))
                results.Add(new(display ?? pkgName, version ?? "", pkgName));
            display = version = pkgName = null;
        }

        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) { Flush(); continue; }
            var idx = line.IndexOf(':');
            if (idx <= 0) continue;
            var key = line[..idx].Trim();
            var val = line[(idx + 1)..].Trim();
            if (key.Equals("DisplayName", StringComparison.OrdinalIgnoreCase)) display = val;
            else if (key.Equals("Version", StringComparison.OrdinalIgnoreCase)) version = val;
            else if (key.Equals("PackageName", StringComparison.OrdinalIgnoreCase)) pkgName = val;
        }
        Flush();
        return results;
    }

    private static (int ExitCode, string StdOut, string StdErr, bool Cancelled) RunDism(IReadOnlyList<string> args, CancellationToken ct)
    {
        var exe = Path.Combine(Environment.SystemDirectory, "dism.exe");
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        return BoundedWindowsTool.Run(psi, TimeSpan.FromMinutes(10), ct);
    }
}
