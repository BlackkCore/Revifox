using System.Security;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine.Windows;

public sealed record StartupEntryObservation(
    bool Exists,
    EnabledState? State,
    string Command,
    bool PublisherIsMicrosoft,
    bool PolicyControlled,
    string Fingerprint);

/// <summary>
/// Startup entries by exact Run scope. Enumeration (from <see cref="IStartupEnumerator"/>) is how a discovered item is found; the scope-bound
/// <see cref="Probe(RunScope, string)"/> and <see cref="SetEnabled(RunScope, string, EnabledState)"/> act on exactly that scope, never on the first match across scopes.
/// The name-based members stay for existing catalog entries and refuse as ambiguous when the same name exists in more than one scope.
/// </summary>
public interface IStartupEntryStore : IStartupEnumerator
{
    StartupEntryObservation? Probe(RunScope scope, string name);
    AdapterResult SetEnabled(RunScope scope, string name, EnabledState state);

    /// <summary>
    /// Name-based: null when the name is in no scope, and also when it is in more than one (ambiguous). <paramref name="includeCurrentUser"/> false
    /// leaves HKCU out (it is the engine account's hive, not the caller's, when they differ).
    /// </summary>
    StartupEntryObservation? Probe(string entryId, bool includeCurrentUser = true) =>
        ScopesHolding(entryId, includeCurrentUser) is [var only] ? Probe(only, entryId) : null;

    AdapterResult SetEnabled(string entryId, EnabledState state, bool includeCurrentUser = true)
    {
        if (string.IsNullOrWhiteSpace(entryId) || SecurityDenyList.IsProtected(entryId))
            return AdapterResult.Failed("protected or invalid startup entry");
        var holding = ScopesHolding(entryId, includeCurrentUser);
        return holding.Count switch
        {
            0 => AdapterResult.NotApplicable($"startup entry '{entryId}' no longer exists"),
            1 => SetEnabled(holding[0], entryId, state),
            _ => AdapterResult.Failed("startup entry name exists in more than one Run scope; refused as ambiguous"),
        };
    }

    private List<RunScope> ScopesHolding(string name, bool includeCurrentUser) =>
        Enum.GetValues<RunScope>().Where(s => (includeCurrentUser || s != RunScope.CurrentUser) && Probe(s, name) is not null).ToList();
}

/// <summary>
/// Handle-bound Windows startup entry store operating on <c>Run</c> + <c>StartupApproved\Run</c> (the native Windows
/// reversible Task-Manager startup toggle probed in M2). Preserves the original <c>Run</c> command untouched so undo is lossless.
/// </summary>
public sealed class WindowsStartupEntryStore : IStartupEntryStore
{
    private const string RunSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string ApprovedRunSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    private const string ApprovedRun32SubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";
    private const int MaxValuesPerScope = 512;

    private static (RegistryHive Hive, RegistryView RunView, string ApprovedSubKey) Spec(RunScope scope) => scope switch
    {
        RunScope.CurrentUser => (RegistryHive.CurrentUser, RegistryView.Registry64, ApprovedRunSubKey),
        RunScope.Machine64 => (RegistryHive.LocalMachine, RegistryView.Registry64, ApprovedRunSubKey),
        RunScope.Machine32 => (RegistryHive.LocalMachine, RegistryView.Registry32, ApprovedRun32SubKey),
        _ => throw new ArgumentOutOfRangeException(nameof(scope)),
    };

    public StartupEntryObservation? Probe(RunScope scope, string name)
    {
        if (!Enum.IsDefined(scope) || string.IsNullOrWhiteSpace(name) || SecurityDenyList.IsProtected(name)) return null;
        return TryProbeScope(scope, name);
    }

    public AdapterResult SetEnabled(RunScope scope, string name, EnabledState state)
    {
        if (!Enum.IsDefined(scope) || string.IsNullOrWhiteSpace(name) || SecurityDenyList.IsProtected(name))
            return AdapterResult.Failed("protected or invalid startup entry");
        if (TryProbeScope(scope, name) is null) return AdapterResult.NotApplicable($"startup entry '{name}' no longer exists");
        try
        {
            var (hive, _, approvedSubKey) = Spec(scope);
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var approvedKey = baseKey.OpenSubKey(approvedSubKey, writable: true)
                ?? baseKey.CreateSubKey(approvedSubKey, writable: true);
            if (approvedKey is null) return AdapterResult.Failed("could not open StartupApproved key");

            approvedKey.SetValue(name, BuildApprovalBytes(state), RegistryValueKind.Binary);
            return AdapterResult.Ok;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return AdapterResult.Failed("could not write StartupApproved value: " + ex.Message);
        }
    }

    /// <summary>Every readable Run value in the three scopes (protected names are never emitted). The command line stays inside the store.</summary>
    public IReadOnlyList<DiscoveredStartup> Enumerate()
    {
        var found = new List<DiscoveredStartup>();
        foreach (var scope in Enum.GetValues<RunScope>())
        {
            string[] names;
            try
            {
                var (hive, view, _) = Spec(scope);
                using var runBase = RegistryKey.OpenBaseKey(hive, view);
                using var runKey = runBase.OpenSubKey(RunSubKey, writable: false);
                names = runKey?.GetValueNames().Take(MaxValuesPerScope).ToArray() ?? [];
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                continue;
            }
            foreach (var name in names)
                if (Probe(scope, name) is { } o)
                    found.Add(new(scope, name, StartupTargetToken.For(scope, name), o.State, o.PublisherIsMicrosoft, o.PolicyControlled, o.Fingerprint));
        }
        return found;
    }

    internal static byte[] BuildApprovalBytes(EnabledState state)
    {
        var bytes = new byte[12];
        if (state == EnabledState.Enabled)
        {
            bytes[0] = 0x02;
        }
        else
        {
            bytes[0] = 0x03;
            var ft = DateTime.UtcNow.ToFileTimeUtc();
            BitConverter.GetBytes(ft).CopyTo(bytes, 4);
        }
        return bytes;
    }

    internal static EnabledState? ParseApprovalBytes(byte[]? raw)
    {
        if (raw is null || raw.Length == 0) return EnabledState.Enabled; // Windows treats absent StartupApproved record on an active Run item as enabled
        return raw[0] switch
        {
            0x02 or 0x06 => EnabledState.Enabled,
            0x03 => EnabledState.Disabled,
            _ => null, // unknown parity byte fails closed
        };
    }

    /// <summary>A Run value whose COMMAND is protected or a Windows component is invisible, whatever its value name says. A false positive only hides an item.</summary>
    internal static bool IsHiddenCommand(string command) =>
        SecurityDenyList.IsProtected(command) || WindowsServiceControlStore.IsUnderProgramFilesWindows(command);

    private static StartupEntryObservation? TryProbeScope(RunScope scope, string entryId)
    {
        try
        {
            var (hive, runView, approvedSubKey) = Spec(scope);
            using var runBase = RegistryKey.OpenBaseKey(hive, runView);
            using var runKey = runBase.OpenSubKey(RunSubKey, writable: false);
            if (runKey is null) return null;
            var rawCmd = runKey.GetValue(entryId, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (rawCmd is not string command || string.IsNullOrWhiteSpace(command) || IsHiddenCommand(command)) return null;

            byte[]? approvalBytes = null;
            using (var appBase = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64))
            using (var appKey = appBase.OpenSubKey(approvedSubKey, writable: false))
            {
                approvalBytes = appKey?.GetValue(entryId, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as byte[];
            }

            var state = ParseApprovalBytes(approvalBytes);
            var isMs = TargetPolicy.LooksMicrosoftOrWindows(entryId) || WindowsServiceControlStore.LooksLikeWindowsOrMicrosoftBinary(command);
            var fp = $"image:{WindowsServiceControlStore.HashToken(hive + "|" + command)},policy:none";
            return new(true, state, command, isMs, PolicyControlled: false, fp);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return null;
        }
    }
}
