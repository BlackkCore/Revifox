using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows;

/// <param name="RegisteredStatus">This account's registrations. Not Ok means the list is unknown, not empty.</param>
/// <param name="ProvisionedStatus">The machine's list of packages Windows adds to new accounts.</param>
public sealed record StoreAppReadResult(IReadOnlyList<AppXPackageDescriptor> Packages, SourceStatus RegisteredStatus, SourceStatus ProvisionedStatus);

/// <summary>
/// Store (MSIX/AppX) packages, read-only and unelevated: this account's registrations and the machine's list of packages
/// Windows adds to new accounts. Packages registered only for other accounts are not read, and nothing here can remove one.
/// </summary>
public static class StoreAppReader
{
    private const string RegisteredKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    private const string ProvisionedKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";

    // shortcut: the registry does not say which packages are frameworks (the analyzer protects them by name); read the package manifests if a framework is ever missed.
    public static StoreAppReadResult Read(IRegistryReader registry, string? windowsDirectory = null)
    {
        var windows = (windowsDirectory ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows)).TrimEnd('\\') + "\\";
        var byFamily = new Dictionary<string, AppXPackageDescriptor>(StringComparer.OrdinalIgnoreCase);

        var registered = registry.SubKeyNames(RegistryHive.CurrentUser, RegistryView.Registry64, RegisteredKey);
        foreach (var fullName in registered.Data ?? [])
        {
            if (Parse(fullName) is not { } p) continue;
            var key = RegisteredKey + "\\" + fullName;
            var root = registry.ReadString(RegistryHive.CurrentUser, RegistryView.Registry64, key, "PackageRootFolder").Data;
            var shown = registry.ReadString(RegistryHive.CurrentUser, RegistryView.Registry64, key, "DisplayName").Data;
            // An unresolved resource reference is not a name. Some Windows parts are named by a GUID; their folder says what they are.
            if (string.IsNullOrWhiteSpace(shown) || shown.StartsWith('@') || shown.StartsWith("ms-resource", StringComparison.OrdinalIgnoreCase))
                shown = Guid.TryParse(p.Name, out _) && root is not null ? Path.GetFileName(root).Split('_')[0] : p.Name;
            Keep(byFamily, new AppXPackageDescriptor(p.Family, fullName, shown, null, p.Version, null,
                IsProvisionedForFutureUsers: false, IsSystem: root?.StartsWith(windows, StringComparison.OrdinalIgnoreCase) == true));
        }

        var provisioned = registry.SubKeyNames(RegistryHive.LocalMachine, RegistryView.Registry64, ProvisionedKey);
        foreach (var fullName in provisioned.Data ?? [])
        {
            if (Parse(fullName) is not { } p) continue;
            byFamily[p.Family] = byFamily.TryGetValue(p.Family, out var mine)
                ? mine with { IsProvisionedForFutureUsers = true }
                : new AppXPackageDescriptor(p.Family, fullName, p.Name, null, p.Version, null, IsProvisionedForFutureUsers: true,
                    IsRegisteredForCurrentUser: registered.Status == SourceStatus.Ok ? false : null);
        }

        return new StoreAppReadResult([.. byFamily.Values], registered.Status, provisioned.Status);
    }

    /// <summary>Full name: Name_Version_Architecture_ResourceId_PublisherId. Resource splits are parts of another package.</summary>
    private static (string Name, string Version, string Family)? Parse(string fullName)
    {
        var parts = fullName.Split('_');
        return parts.Length == 5 && parts[0].Length > 0 && parts[4].Length > 0 && !parts[3].StartsWith("split.", StringComparison.OrdinalIgnoreCase)
            ? (parts[0], parts[1], parts[0] + "_" + parts[4])
            : null;
    }

    private static void Keep(Dictionary<string, AppXPackageDescriptor> byFamily, AppXPackageDescriptor next)
    {
        if (!byFamily.TryGetValue(next.PackageFamilyName, out var seen)
            || (System.Version.TryParse(next.Version, out var a) && System.Version.TryParse(seen.Version, out var b) && a > b))
            byFamily[next.PackageFamilyName] = next;
    }
}
