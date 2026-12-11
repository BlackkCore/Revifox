using System.Diagnostics;
using System.Security;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Revifox.Catalog;

namespace Revifox.Engine.Windows;

public sealed record AppPackageObservation(
    bool Exists,
    string PackageFullName,
    string Version,
    bool PublisherIsMicrosoft,
    bool IsProtected,
    string Fingerprint);

public interface IAppPackageStore
{
    AppPackageObservation? Probe(string packageFamilyName);
    AdapterResult Remove(string packageFamilyName, string expectedPackageFullName);
}

/// <summary>
/// Per-user Appx package store. Enumerates read-only from the Windows AppModel repository registry and strictly
/// excludes Store, AppInstaller, Frameworks, SecHealthUI, and all <see cref="SecurityDenyList"/> targets.
/// </summary>
public sealed partial class WindowsAppPackageStore : IAppPackageStore
{
    private const string PackagesSubKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

    private static readonly string[] ProtectedPackagePrefixes =
    [
        "Microsoft.WindowsStore",
        "Microsoft.DesktopAppInstaller",
        "Microsoft.SecHealthUI",
        "Microsoft.Windows.SecHealthUI",
        "Microsoft.UI.",
        "Microsoft.VCLibs",
        "Microsoft.NET.",
        "Microsoft.WindowsAppRuntime",
        "Microsoft.Services.Store",
        "Microsoft.Windows.ShellExperienceHost",
        "Microsoft.Windows.StartMenuExperienceHost",
        "Microsoft.Windows.Search",
        "Microsoft.AAD.BrokerPlugin",
        "Microsoft.AccountsControl",
        "Microsoft.LockApp",
        // Edge and its WebView runtime are never removed by Revifox.
        "Microsoft.MicrosoftEdge",
        // Accessibility and hardware-companion packages.
        "Microsoft.Windows.NarratorQuickStart",
        "Microsoft.HEIFImageExtension",
        "Microsoft.HEVCVideoExtension",
        "Microsoft.VP9VideoExtensions",
        "Microsoft.WebpImageExtension",
        "Microsoft.RawImageExtension",
        "NVIDIACorp.",
        "RealtekSemiconductorCorp.",
        "AppUp.IntelGraphicsExperience",
        "AdvancedMicroDevicesInc-",
    ];

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafePackageName();

    public static bool IsProtectedPackage(string packageFamilyName)
    {
        if (string.IsNullOrWhiteSpace(packageFamilyName)) return true;
        if (SecurityDenyList.IsProtected(packageFamilyName)) return true;
        if (packageFamilyName.Contains("Framework", StringComparison.OrdinalIgnoreCase)) return true;
        return ProtectedPackagePrefixes.Any(p => packageFamilyName.StartsWith(p, StringComparison.OrdinalIgnoreCase));
    }

    public AppPackageObservation? Probe(string packageFamilyName)
    {
        if (!SafePackageName().IsMatch(packageFamilyName ?? "") || IsProtectedPackage(packageFamilyName!))
            return null;

        try
        {
            var sep = packageFamilyName!.LastIndexOf('_');
            if (sep <= 0 || sep >= packageFamilyName.Length - 1) return null;
            var namePrefix = packageFamilyName[..sep] + "_";
            var publisherId = "_" + packageFamilyName[(sep + 1)..];

            using var hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
            using var repo = hkcu.OpenSubKey(PackagesSubKey, writable: false);
            if (repo is null) return null;

            foreach (var fullName in repo.GetSubKeyNames())
            {
                if (!fullName.StartsWith(namePrefix, StringComparison.OrdinalIgnoreCase)
                    || !fullName.EndsWith(publisherId, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!SafePackageName().IsMatch(fullName)) continue;

                var parts = fullName.Split('_');
                var version = parts.Length >= 2 ? parts[1] : "0";
                var isMs = packageFamilyName.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase)
                    || packageFamilyName.StartsWith("MicrosoftCorporationII.", StringComparison.OrdinalIgnoreCase)
                    || packageFamilyName.StartsWith("Windows.", StringComparison.OrdinalIgnoreCase);
                var fp = $"image:{WindowsServiceControlStore.HashToken(fullName)},policy:none";
                return new(true, fullName, version, isMs, IsProtected: false, fp);
            }
            return null;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return null;
        }
    }

    public AdapterResult Remove(string packageFamilyName, string expectedPackageFullName)
    {
        if (IsProtectedPackage(packageFamilyName) || !SafePackageName().IsMatch(expectedPackageFullName))
            return AdapterResult.Failed("refused to remove protected or invalid package");

        var current = Probe(packageFamilyName);
        if (current is null || !current.Exists)
            return AdapterResult.NotApplicable("package is no longer installed");
        if (!string.Equals(current.PackageFullName, expectedPackageFullName, StringComparison.Ordinal))
            return AdapterResult.PreconditionFailed("package full name changed before removal");

        var psExe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var psi = new ProcessStartInfo(psExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add("param([string]$pkg) Remove-AppxPackage -Package $pkg -ErrorAction Stop");
        psi.ArgumentList.Add(expectedPackageFullName);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Could not start PowerShell.");
        var stderr = proc.StandardError.ReadToEnd();
        if (!proc.WaitForExit(60_000))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return AdapterResult.Failed("package removal timed out");
        }
        return proc.ExitCode == 0 ? AdapterResult.Ok : AdapterResult.Failed($"Remove-AppxPackage failed (exit {proc.ExitCode}): {stderr.Trim()}");
    }
}
