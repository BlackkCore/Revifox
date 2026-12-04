using Microsoft.Win32;

namespace Revifox.Core;

/// <summary>Whether the binaries are running from an admin-protected Program Files install or a portable/dev folder.</summary>
public enum RuntimeMode
{
    /// <summary>Running outside a trusted Program Files install root: diagnosis-only per spec §11 (no privileged engine fixes or watcher task).</summary>
    Portable,
    /// <summary>Running from a trusted Program Files install root: eligible for installed mode (subject to ACL, signature, and validation gates).</summary>
    Installed,
}

/// <summary>
/// Authoritative production paths and path-validation rules (spec §9, §11, §17; threats T3, T4, T6).
/// Only computes and validates paths; never creates directories or mutates the filesystem.
/// </summary>
public static class AppPaths
{
    public const string ProductFolderName = "Revifox";
    public const string DataFolderName = "Revifox";
    public const string EngineSubfolder = "engine";
    public const string MeasurementsSubfolder = "measurements";
    public const string ExportSubfolder = "export";
    public const string CatalogSubfolder = "catalog";
    public const string UpdatesSubfolder = "updates";
    public const string MeasurementsDbFileName = "measurements.db";
    public const string AppliedChangesFileName = "applied-changes.json";
    public const string UserStateDbFileName = "user-state.db";
    public const string JournalDbFileName = "journal.db";
    public const string JournalMacKeyFileName = "journal.key";
    public const string AppExeName = "Revifox.App.exe";
    public const string ProbesExeName = "Revifox.Probes.exe";
    public const string WatcherExeName = "Revifox.Watcher.exe";
    public const string EngineHostExeName = "Revifox.Engine.Host.exe";

    public static string DefaultInstallRoot =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), ProductFolderName);

    /// <summary>Where setup records the folder the person chose (64-bit HKLM, writable by administrators only).</summary>
    public const string InstallRegistryKey = @"SOFTWARE\Revifox";
    public const string InstallDirValueName = "InstallDir";

    /// <summary>The one trusted install folder: what setup recorded, else the default.</summary>
    public static string InstallRoot => ResolveInstallRoot(ReadRecordedInstallDir());

    public static string ResolveInstallRoot(string? recorded)
    {
        var folder = recorded?.TrimEnd('\\');
        return folder is { Length: > 3 } && !HasUnsafePathSyntax(folder) && !ContainsTraversalSegment(folder) ? folder : DefaultInstallRoot;
    }

    public static string? ReadRecordedInstallDir()
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = machine.OpenSubKey(InstallRegistryKey);
            return key?.GetValue(InstallDirValueName) as string;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { return null; }
    }

    public static string DefaultProgramDataRoot =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), DataFolderName);

    /// <summary>Per-user writable state directory (<c>%LOCALAPPDATA%\Revifox</c>) for user-initiated scans and "Keep as is" suppressions (T16).</summary>
    public static string DefaultUserStateDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), DataFolderName);

    public static string DefaultUserStateDbPath =>
        Path.Combine(DefaultUserStateDirectory, UserStateDbFileName);

    /// <summary>Admin-only engine state (SYSTEM + Administrators only): journal.db, journal.key, catalog cache, staged updates.</summary>
    public static string DefaultEngineDataDirectory =>
        Path.Combine(DefaultProgramDataRoot, EngineSubfolder);

    /// <summary>Shared measurement store directory (SYSTEM/Administrators full, LOCAL SERVICE modify, Users read-only).</summary>
    public static string DefaultMeasurementsDirectory =>
        Path.Combine(DefaultProgramDataRoot, MeasurementsSubfolder);

    public static string DefaultMeasurementsDbPath =>
        Path.Combine(DefaultMeasurementsDirectory, MeasurementsDbFileName);

    /// <summary>Minimal journal-derived summary of real applied/reverted changes, written by the elevated engine and readable by standard users.</summary>
    public static string DefaultAppliedChangesPath =>
        Path.Combine(DefaultExportDirectory, AppliedChangesFileName);

    /// <summary>What the elevated engine publishes for standard users (SYSTEM/Administrators write, Users read). No service account writes here.</summary>
    public static string DefaultExportDirectory =>
        Path.Combine(DefaultProgramDataRoot, ExportSubfolder);

    /// <summary>The export belonging to a data root, found from its measurements database (<c>root\measurements\x.db</c> to <c>root\export\…</c>).</summary>
    public static string AppliedChangesPathFor(string measurementsDbPath) =>
        Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(measurementsDbPath)))!, ExportSubfolder, AppliedChangesFileName);

    public static string DefaultCatalogCacheDirectory =>
        Path.Combine(DefaultEngineDataDirectory, CatalogSubfolder);

    public static string DefaultUpdatesDirectory =>
        Path.Combine(DefaultEngineDataDirectory, UpdatesSubfolder);

    /// <summary>
    /// Determines whether <paramref name="executablePath"/> lives strictly under a trusted Program Files install root.
    /// Rejects relative paths, UNC/device paths, traversal, and sibling prefix tricks (e.g. <c>Program Files\RevifoxEvil</c>).
    /// </summary>
    public static RuntimeMode DetectRuntimeMode(string? executablePath, IReadOnlyList<string>? trustedInstallRoots = null)
    {
        if (string.IsNullOrWhiteSpace(executablePath)) return RuntimeMode.Portable;
        IReadOnlyList<string> roots = trustedInstallRoots ?? [InstallRoot];
        foreach (var root in roots)
        {
            if (IsPathUnderRoot(executablePath, root))
                return RuntimeMode.Installed;
        }
        return RuntimeMode.Portable;
    }

    /// <summary>
    /// True iff <paramref name="candidatePath"/> is a fully-qualified local path (not UNC, not device path, no control chars)
    /// that resolves strictly inside <paramref name="rootPath"/> (not equal to root itself, and trailing-separator guarded).
    /// </summary>
    public static bool IsPathUnderRoot(string? candidatePath, string? rootPath)
    {
        if (string.IsNullOrWhiteSpace(candidatePath) || string.IsNullOrWhiteSpace(rootPath)) return false;
        if (HasUnsafePathSyntax(candidatePath) || HasUnsafePathSyntax(rootPath)) return false;

        string fullCandidate, fullRoot;
        try
        {
            fullCandidate = Path.GetFullPath(candidatePath);
            fullRoot = Path.GetFullPath(rootPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (!fullRoot.EndsWith(Path.DirectorySeparatorChar))
            fullRoot += Path.DirectorySeparatorChar;

        return fullCandidate.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase)
            && fullCandidate.Length > fullRoot.Length;
    }

    /// <summary>
    /// Validates a database path override (e.g. <c>--db</c> or <c>REVIFOX_DB</c>) against arbitrary-path write threats (T4/T6).
    /// When <paramref name="strictAdminOnly"/> is true (installed/task mode), the path MUST resolve inside <paramref name="allowedRoot"/>
    /// (defaulting to <see cref="DefaultMeasurementsDirectory"/>) and end with <c>.db</c>.
    /// Even in dev/non-installed mode, UNC/device paths, traversal segments, control chars, and Windows/Program Files system directories are refused.
    /// </summary>
    public static bool TryValidateDatabasePath(
        string? candidatePath,
        bool strictAdminOnly,
        out string normalizedPath,
        out string reason,
        string? allowedRoot = null)
    {
        normalizedPath = "";
        reason = "";

        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            reason = "Database path is empty.";
            return false;
        }

        if (HasUnsafePathSyntax(candidatePath))
        {
            reason = "Database path must be a fully-qualified local path without UNC/device prefixes or control characters.";
            return false;
        }

        if (ContainsTraversalSegment(candidatePath))
        {
            reason = "Database path must not contain parent-directory traversal segments.";
            return false;
        }

        string full;
        try
        {
            full = Path.GetFullPath(candidatePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            reason = "Database path is malformed.";
            return false;
        }

        if (!string.Equals(Path.GetExtension(full), ".db", StringComparison.OrdinalIgnoreCase))
        {
            reason = "Database path must end with .db.";
            return false;
        }

        if (IsUnderForbiddenSystemRoot(full))
        {
            reason = "Database path cannot target Windows or Program Files directories.";
            return false;
        }

        if (strictAdminOnly)
        {
            var root = allowedRoot ?? DefaultMeasurementsDirectory;
            if (!IsPathUnderRoot(full, root))
            {
                reason = "In installed mode, database path must reside inside the approved ProgramData measurements directory.";
                return false;
            }
        }

        normalizedPath = full;
        return true;
    }

    /// <summary>
    /// Resolves the UI's read-only database path. In installed mode, defaults to the admin-owned ProgramData measurements DB
    /// and ignores untrusted <c>REVIFOX_DB</c> overrides outside ProgramData unless explicitly in Portable/dev mode.
    /// </summary>
    public static string ResolveAppDatabasePath(RuntimeMode mode, string? envOverride)
    {
        if (mode == RuntimeMode.Installed)
        {
            if (!string.IsNullOrWhiteSpace(envOverride)
                && TryValidateDatabasePath(envOverride, strictAdminOnly: true, out var safeInstalled, out _))
            {
                return safeInstalled;
            }
            return DefaultMeasurementsDbPath;
        }

        if (!string.IsNullOrWhiteSpace(envOverride))
            return envOverride;
        return DevPaths.DefaultDatabasePath;
    }

    /// <summary>
    /// Resolves the per-user writable state database (stores user-initiated Scan metrics and "Keep as is" suppressions).
    /// In <see cref="RuntimeMode.Installed"/>, this ALWAYS stays in the user's own profile (<c>%LOCALAPPDATA%\Revifox\user-state.db</c>)
    /// so the shared ProgramData <c>measurements.db</c> remains strictly read-only for standard users.
    /// In <see cref="RuntimeMode.Portable"/>, defaults to <paramref name="sharedDatabasePath"/> unless overridden by <c>REVIFOX_USER_DB</c>.
    /// </summary>
    public static string ResolveUserStateDatabasePath(RuntimeMode mode, string sharedDatabasePath, string? userDbEnvOverride = null)
    {
        if (mode == RuntimeMode.Installed)
        {
            if (!string.IsNullOrWhiteSpace(userDbEnvOverride)
                && TryValidateDatabasePath(userDbEnvOverride, strictAdminOnly: false, out var safeOverride, out _)
                && !IsPathUnderRoot(safeOverride, DefaultProgramDataRoot))
            {
                return safeOverride;
            }
            return DefaultUserStateDbPath;
        }

        if (!string.IsNullOrWhiteSpace(userDbEnvOverride))
            return userDbEnvOverride;

        return sharedDatabasePath;
    }

    private static bool HasUnsafePathSyntax(string path)
    {
        if (path.Any(char.IsControl)) return true;
        if (!Path.IsPathFullyQualified(path)) return true;
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal)) return true;
        // Reject alternate data streams (colon other than drive letter at index 1).
        if (path.IndexOf(':', 2) >= 0) return true;
        return false;
    }

    private static bool ContainsTraversalSegment(string path)
    {
        var segments = path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var s in segments)
        {
            if (s is ".." or ".") return true;
        }
        return false;
    }

    private static bool IsUnderForbiddenSystemRoot(string fullPath)
    {
        string[] forbidden =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        ];

        foreach (var root in forbidden)
        {
            if (string.IsNullOrWhiteSpace(root)) continue;
            var r = Path.GetFullPath(root);
            if (!r.EndsWith(Path.DirectorySeparatorChar)) r += Path.DirectorySeparatorChar;
            if (fullPath.StartsWith(r, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
}
