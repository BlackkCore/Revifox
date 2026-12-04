using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Per-setting policy check (spec §7): never "a policy key exists", only that this exact value exists directly under the policy key.</summary>
public static class PolicyProbe
{
    /// <param name="policySubKey">Path below <c>HKLM\SOFTWARE\Policies</c>, e.g. <c>Microsoft\Dsh</c>.</param>
    /// <returns>Ok(true/false); a missing policy key is Ok(false); AccessDenied is passed through (callers must treat it as "unknown").</returns>
    public static ReaderResult<bool> IsPolicyControlled(IRegistryReader registry, string policySubKey, string valueName)
    {
        var names = registry.ValueNames(RegistryHive.LocalMachine, RegistryView.Registry64, $@"SOFTWARE\Policies\{policySubKey.Trim('\\')}");
        return names.Status switch
        {
            SourceStatus.Ok => ReaderResult<bool>.Ok(names.Data.Contains(valueName, StringComparer.OrdinalIgnoreCase)),
            SourceStatus.NotAvailable => ReaderResult<bool>.Ok(false),
            _ => new(names.Status, false),
        };
    }
}
