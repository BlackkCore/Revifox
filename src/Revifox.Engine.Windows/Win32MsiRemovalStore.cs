using System.Diagnostics;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core.Apps;

namespace Revifox.Engine.Windows;

public interface IWin32MsiRemovalStore
{
    bool IsProductInstalled(string msiProductCode, AppRemovalScope scope, Win32ArchitectureView view);
    Win32RemovalResult UninstallMsi(Win32ProductDescriptor product, bool allowInteractiveUi, CancellationToken cancellationToken = default);
}

/// <summary>
/// verified Windows Installer (MSI) removal store.
/// Invokes strictly <c>%SystemRoot%\System32\msiexec.exe</c> with a validated braced GUID ProductCode via
/// <see cref="ProcessStartInfo.ArgumentList"/> (never raw ARP strings, never shell). Reconciles 64-bit/32-bit
/// Uninstall inventory before dispatch and after completion.
/// </summary>
public sealed class WindowsMsiRemovalStore : IWin32MsiRemovalStore
{
    private const int ErrorSuccessRebootRequired = 3010;
    private const int ErrorInstallUserExit = 1602;
    private const int ErrorUnknownProduct = 1605;
    private const int ErrorInstallAlreadyRunning = 1618;

    private readonly Func<string, AppRemovalScope, Win32ArchitectureView, bool?> _presenceProbe;
    private readonly Func<IReadOnlyList<string>, CancellationToken, (int ExitCode, string StdErr, bool Cancelled)> _msiRunner;

    private readonly Func<string, AppRemovalScope, Win32ArchitectureView, string?> _displayNameProbe;

    public WindowsMsiRemovalStore(
        Func<string, AppRemovalScope, Win32ArchitectureView, bool?>? presenceProbe = null,
        Func<IReadOnlyList<string>, CancellationToken, (int ExitCode, string StdErr, bool Cancelled)>? msiRunner = null,
        Func<string, AppRemovalScope, Win32ArchitectureView, string?>? displayNameProbe = null)
    {
        _presenceProbe = presenceProbe ?? ProbeUninstallRegistry;
        _msiRunner = msiRunner ?? RunMsiExec;
        _displayNameProbe = displayNameProbe ?? ReadDisplayName;
    }

    public bool IsProductInstalled(string msiProductCode, AppRemovalScope scope, Win32ArchitectureView view) =>
        Win32RemovalEvaluator.IsValidMsiProductCode(msiProductCode)
        && _presenceProbe(msiProductCode.Trim(), scope, view) == true;

    public Win32RemovalResult UninstallMsi(
        Win32ProductDescriptor product,
        bool allowInteractiveUi,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(product);

        if (cancellationToken.IsCancellationRequested)
            return new(Win32RemovalOutcomeStatus.Cancelled, product.ProductId, product.Provider, false, -1, AppRecoveryClassification.NotReversibleDataLostOnRemoval, "Cancelled before dispatch.");

        if (product.Provider != Win32ProviderKind.WindowsInstallerMsi
            || !Win32RemovalEvaluator.IsValidMsiProductCode(product.MsiProductCode)
            || product.IsSystemOrSecurityComponent
            || product.PolicyControlled
            || product.Scope is not (AppRemovalScope.Win32Machine or AppRemovalScope.Win32User)
            || !Enum.IsDefined(product.ArchitectureView)
            || product.Scope == AppRemovalScope.Win32User && !MatchesCurrentUser(product.OwnerSid)
            || SecurityDenyList.IsProtected(product.DisplayName))
        {
            return new(Win32RemovalOutcomeStatus.BlockedUnsupportedOrInvalid, product.ProductId, product.Provider, false, -1, AppRecoveryClassification.NotReversibleDataLostOnRemoval,
                "Refused: product failed verified MSI provider, GUID, policy, or security-deny-list validation.");
        }

        var guid = product.MsiProductCode!.Trim();
        var present = _presenceProbe(guid, product.Scope, product.ArchitectureView);
        if (present is null)
            return new(Win32RemovalOutcomeStatus.Failed, product.ProductId, product.Provider, false, -1,
                AppRecoveryClassification.NotReversibleDataLostOnRemoval, "Could not verify the selected MSI registration.");
        if (present == false)
        {
            return new(Win32RemovalOutcomeStatus.AlreadyAbsent, product.ProductId, product.Provider, ReconciledAbsent: true, 0, AppRecoveryClassification.NotReversibleDataLostOnRemoval,
                "Product is already absent from reconciled Uninstall inventory (no retry needed).");
        }

        // The caller may only know the GUID, so the deny list also checks the name Windows registered; no name, no removal.
        var registeredName = _displayNameProbe(guid, product.Scope, product.ArchitectureView);
        if (string.IsNullOrWhiteSpace(registeredName) || SecurityDenyList.IsProtected(registeredName)
            || registeredName.Contains("Microsoft Edge", StringComparison.OrdinalIgnoreCase))
        {
            return new(Win32RemovalOutcomeStatus.BlockedUnsupportedOrInvalid, product.ProductId, product.Provider, false, -1, AppRecoveryClassification.NotReversibleDataLostOnRemoval,
                "Refused: the registered product name is unreadable, protected or on the security deny list.");
        }

        // Typed argument list only — never raw ARP strings or user-supplied arguments.
        var args = allowInteractiveUi
            ? new[] { "/x", guid, "/norestart" }
            : new[] { "/x", guid, "/qb-", "/norestart" };

        var (exit, stderr, cancelled) = _msiRunner(args, cancellationToken);
        if (cancelled)
            return new(Win32RemovalOutcomeStatus.Cancelled, product.ProductId, product.Provider, false, exit, AppRecoveryClassification.NotReversibleDataLostOnRemoval, "Cancelled during msiexec.");

        var reconciledAbsent = _presenceProbe(guid, product.Scope, product.ArchitectureView) == false;
        var status = exit switch
        {
            0 when reconciledAbsent => Win32RemovalOutcomeStatus.Succeeded,
            ErrorSuccessRebootRequired => Win32RemovalOutcomeStatus.SucceededRebootRequired,
            ErrorInstallUserExit => Win32RemovalOutcomeStatus.UserCancelled,
            ErrorUnknownProduct when reconciledAbsent => Win32RemovalOutcomeStatus.AlreadyAbsent,
            ErrorInstallAlreadyRunning => Win32RemovalOutcomeStatus.BusyAnotherInstallInProgress,
            _ => Win32RemovalOutcomeStatus.Failed,
        };

        var detail = exit == 0 && !reconciledAbsent
            ? "msiexec reported success but the product is still registered; an installer bundle may be holding it."
            : stderr.Trim();
        return new(status, product.ProductId, product.Provider, reconciledAbsent, exit, AppRecoveryClassification.NotReversibleDataLostOnRemoval, detail);
    }

    private static bool MatchesCurrentUser(string? owner)
    {
        if (string.IsNullOrWhiteSpace(owner)) return false;
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        return string.Equals(owner, identity.User?.Value, StringComparison.Ordinal);
    }

    private static string? ReadDisplayName(string bracedGuid, AppRemovalScope scope, Win32ArchitectureView view)
    {
        var hive = scope == AppRemovalScope.Win32User ? RegistryHive.CurrentUser : RegistryHive.LocalMachine;
        var regView = view == Win32ArchitectureView.Bit32Wow64 ? RegistryView.Registry32 : RegistryView.Registry64;
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, regView);
            using var sub = baseKey.OpenSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{bracedGuid}", writable: false);
            return sub?.GetValue("DisplayName") as string;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException) { return null; }
    }

    private static bool? ProbeUninstallRegistry(string bracedGuid, AppRemovalScope scope, Win32ArchitectureView view)
    {
        var hive = scope == AppRemovalScope.Win32User ? RegistryHive.CurrentUser : RegistryHive.LocalMachine;
        var regView = view == Win32ArchitectureView.Bit32Wow64 ? RegistryView.Registry32 : RegistryView.Registry64;
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, regView);
            using var sub = baseKey.OpenSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{bracedGuid}", writable: false);
            return sub is not null;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException) { return null; }
    }

    private static (int ExitCode, string StdErr, bool Cancelled) RunMsiExec(IReadOnlyList<string> args, CancellationToken ct)
    {
        var exe = Path.Combine(Environment.SystemDirectory, "msiexec.exe");
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        var (exit, _, stderr, cancelled) = BoundedWindowsTool.Run(psi, TimeSpan.FromMinutes(10), ct);
        return (exit, stderr, cancelled);
    }
}
