using Microsoft.Win32;
using Revifox.Core;
using System.Text.RegularExpressions;

namespace Revifox.Engine.Windows;

public sealed record PerAppGpuPreferenceState(
    bool Exists,
    string? RawValue,
    WindowsGpuPreference? ParsedPreference,
    string Fingerprint);

public sealed record PerAppGpuPreferenceResult(bool Succeeded, bool ConflictDetected, string Detail = "");

public interface IPerAppGpuPreferenceStore
{
    PerAppGpuPreferenceState Probe(string executableFullPath);
    PerAppGpuPreferenceResult SetPreference(string executableFullPath, WindowsGpuPreference preference, string expectedFingerprint);
    PerAppGpuPreferenceResult Restore(string executableFullPath, PerAppGpuPreferenceState originalState, string expectedCurrentFingerprint);
}

/// <summary>
/// documented Windows per-application GPU preference store
/// (<c>HKCU\Software\Microsoft\DirectX\UserGpuPreferences</c>).
/// Captures exact prior value or absence, rejects external edits on Apply/Restore, refuses wrong-account
/// HKCU access (<paramref name="callerIsEngineUser"/> == false), and restores exact original bytes/absence.
/// </summary>
public sealed partial class WindowsPerAppGpuPreferenceStore : IPerAppGpuPreferenceStore
{
    public const string DirectXSubKey = @"Software\Microsoft\DirectX\UserGpuPreferences";
    private readonly bool? _callerIsEngineUser;
    private readonly Func<string, string?> _readRaw;
    private readonly Action<string, string> _writeRaw;
    private readonly Action<string> _deleteRaw;

    public WindowsPerAppGpuPreferenceStore(
        bool? callerIsEngineUser = null,
        Func<string, string?>? readRaw = null,
        Action<string, string>? writeRaw = null,
        Action<string>? deleteRaw = null)
    {
        _callerIsEngineUser = callerIsEngineUser;
        _readRaw = readRaw ?? ReadFromRegistry;
        _writeRaw = writeRaw ?? WriteToRegistry;
        _deleteRaw = deleteRaw ?? DeleteFromRegistry;
    }

    public PerAppGpuPreferenceState Probe(string executableFullPath)
    {
        if (!IsBoundPath(executableFullPath))
            return new(false, null, null, "denied-or-invalid");

        string? raw;
        try { raw = _readRaw(executableFullPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return new(false, null, null, "denied-or-invalid");
        }
        if (raw is null)
            return new(false, null, null, "absent");

        var parsed = ParsePreference(raw);
        return new(true, raw, parsed, FingerprintOf(raw));
    }

    /// <summary>The store's fingerprint of a raw value (null = absent): lets a caller carry an approved read into the final compare instead of re-reading.</summary>
    public static string FingerprintOf(string? raw) => raw is null ? "absent" : $"raw:{WindowsServiceControlStore.HashToken(raw)}";

    public PerAppGpuPreferenceResult SetPreference(string executableFullPath, WindowsGpuPreference preference, string expectedFingerprint)
    {
        if (!IsBoundPath(executableFullPath) || !Enum.IsDefined(preference))
            return new(false, false, "An exact executable path, known user and valid preference are required.");

        var current = Probe(executableFullPath);
        if (current.Fingerprint == "denied-or-invalid")
            return new(false, false, "The original native GPU preference could not be read.");
        if (!string.Equals(current.Fingerprint, expectedFingerprint, StringComparison.Ordinal))
            return new(false, true, "per-app GPU preference changed externally before Apply");

        var previous = current.RawValue ?? "";
        var gpu = GpuProperty().Matches(previous);
        if (gpu.Count > 1) return new(false, false, "The preference contains multiple GPU values.");
        var property = $"GpuPreference={(int)preference}";
        var desired = gpu.Count == 1
            ? GpuProperty().Replace(previous, match => match.Groups[1].Value + property, 1)
            : previous + (previous.Length == 0 || previous.EndsWith(';') ? "" : ";") + property + ";";
        _writeRaw(executableFullPath, desired);
        return VerifyWrite(executableFullPath, desired);
    }

    public PerAppGpuPreferenceResult Restore(string executableFullPath, PerAppGpuPreferenceState originalState, string expectedCurrentFingerprint)
    {
        ArgumentNullException.ThrowIfNull(originalState);
        if (!IsBoundPath(executableFullPath) || originalState.Exists != (originalState.RawValue is not null)
            || originalState.Fingerprint == "denied-or-invalid")
            return new(false, false, "The original preference and target account must be exact.");

        var current = Probe(executableFullPath);
        if (current.Fingerprint == "denied-or-invalid")
            return new(false, false, "The current native GPU preference could not be read.");
        if (!string.Equals(current.Fingerprint, expectedCurrentFingerprint, StringComparison.Ordinal))
            return new(false, true, "per-app GPU preference was modified externally after Apply; preserving external state");

        if (!originalState.Exists || originalState.RawValue is null)
            _deleteRaw(executableFullPath);
        else
            _writeRaw(executableFullPath, originalState.RawValue);

        return VerifyWrite(executableFullPath, originalState.RawValue);
    }

    private bool IsBoundPath(string path) => _callerIsEngineUser == true && !string.IsNullOrWhiteSpace(path)
        && Path.IsPathFullyQualified(path) && string.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase);

    private PerAppGpuPreferenceResult VerifyWrite(string path, string? expected)
    {
        var readback = Probe(path);
        return readback.Fingerprint != "denied-or-invalid" && readback.RawValue == expected
            ? new(true, false)
            : new(false, false, "The requested GPU preference could not be verified after writing.");
    }

    [GeneratedRegex(@"(^|;)\s*GpuPreference\s*=[^;]*", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GpuProperty();

    internal static WindowsGpuPreference? ParsePreference(string raw)
    {
        foreach (var part in raw.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var kv = part.Split('=', 2);
            if (kv.Length == 2
                && kv[0].Trim().Equals("GpuPreference", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(kv[1].Trim(), out var num)
                && Enum.IsDefined(typeof(WindowsGpuPreference), num))
            {
                return (WindowsGpuPreference)num;
            }
        }
        return null;
    }

    private static string? ReadFromRegistry(string exePath)
    {
        using var key = Registry.CurrentUser.OpenSubKey(DirectXSubKey, writable: false);
        var value = key?.GetValue(exePath, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (value is null) return null;
        if (value is not string raw || key!.GetValueKind(exePath) != RegistryValueKind.String)
            throw new IOException("Unsupported native GPU preference type.");
        return raw;
    }

    private static void WriteToRegistry(string exePath, string value)
    {
        using var key = Registry.CurrentUser.CreateSubKey(DirectXSubKey, writable: true);
        key.SetValue(exePath, value, RegistryValueKind.String);
    }

    private static void DeleteFromRegistry(string exePath)
    {
        using var key = Registry.CurrentUser.OpenSubKey(DirectXSubKey, writable: true);
        key?.DeleteValue(exePath, throwOnMissingValue: false);
    }
}
