using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Read-only listing of the two Startup folders; file NAMES only (never paths, contents or sub-directories).</summary>
public interface IDirectoryLister
{
    /// <summary>Ok (empty) when the folder is absent, Denied when access is refused, ReadError when it cannot be read or its absence cannot be established.</summary>
    ReaderResult<IReadOnlyList<string>> StartupFileNames(bool machineWide);
}

public sealed class WindowsDirectoryLister : IDirectoryLister
{
    public ReaderResult<IReadOnlyList<string>> StartupFileNames(bool machineWide) =>
        ListFileNames(Environment.GetFolderPath(machineWide ? Environment.SpecialFolder.CommonStartup : Environment.SpecialFolder.Startup));

    /// <summary>
    /// Lists the file names of one folder. An empty path or a folder that is really absent has nothing to list: Ok and empty. DirectoryNotFound
    /// counts as absent only when the parent exists or the path is on a present local fixed drive; a redirected folder on an offline share or an
    /// unmounted drive throws the same exception but is unknown, so it is ReadError. <paramref name="dirExists"/> is the test seam.
    /// </summary>
    public static ReaderResult<IReadOnlyList<string>> ListFileNames(string dir, Func<string, bool>? dirExists = null)
    {
        if (dir.Length == 0) return ReaderResult<IReadOnlyList<string>>.Ok([]);
        try
        {
            return ReaderResult<IReadOnlyList<string>>.Ok(Directory.EnumerateFiles(dir).Select(Path.GetFileName).OfType<string>().ToList());
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException)
        {
            return ReaderResult<IReadOnlyList<string>>.Denied([]);
        }
        catch (DirectoryNotFoundException)
        {
            return IsAbsent(dir, dirExists ?? Directory.Exists) ? ReaderResult<IReadOnlyList<string>>.Ok([]) : ReaderResult<IReadOnlyList<string>>.ReadError([]);
        }
        catch (Exception e) when (e is IOException or ArgumentException)
        {
            return ReaderResult<IReadOnlyList<string>>.ReadError([]); // exists but unreadable: the list is unknown
        }
    }

    /// <summary>True when "not found" is believable: the parent folder exists, or the root is a present local fixed drive.</summary>
    public static bool IsAbsent(string dir, Func<string, bool> dirExists)
    {
        var parent = Path.GetDirectoryName(dir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (parent is { Length: > 0 } && dirExists(parent)) return true;
        var root = Path.GetPathRoot(dir);
        if (string.IsNullOrEmpty(root) || !dirExists(root)) return false;
        try { return new DriveInfo(root).DriveType == DriveType.Fixed; }
        catch (Exception e) when (e is ArgumentException or IOException) { return false; } // UNC roots are not drives
    }
}

/// <param name="SourceStatuses">One entry per <see cref="StartupSource"/>, so a partially denied read is visible instead of silently smaller.</param>
public sealed record StartupReadResult(SourceStatus Status, IReadOnlyList<StartupItem> Items, IReadOnlyDictionary<StartupSource, SourceStatus> SourceStatuses);

/// <summary>
/// Persistent start-with-Windows items: Run (HKLM 64-bit, HKLM 32-bit view, HKCU) and the two Startup folders, each with its StartupApproved state.
/// RunOnce is NOT listed (entries run once and delete themselves, so they are not persistent startup items).
/// Scheduled-task and auto-start-service sources are not implemented in M2: they report <see cref="SourceStatus.NotAvailable"/> and yield no items.
/// For the implemented sources a Run key that does not exist, or a Startup folder that does not exist, is Ok and empty (nothing starts from there);
/// only access denied, a read error (also on one entry's StartupApproved state) or an unreadable folder makes a source not Ok.
/// Name and CommandPath are capped at 256 characters.
/// </summary>
public static class StartupItemReader
{
    private const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string ApprovedKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

    /// <summary>
    /// The sources this reader really reads; the others always report NotAvailable with no items. Callers judge snapshot completeness from these only.
    /// TODO: adding a source here needs a re-baseline plan first: the first snapshot after the change would emit one StartupItemAdded per new item
    /// (e.g. a new snapshot kind/baselineKey, or suppress events for newly implemented sources).
    /// </summary>
    public static IReadOnlyList<StartupSource> ImplementedSources { get; } =
        [StartupSource.RunKeyMachine, StartupSource.RunKey32, StartupSource.RunKeyUser, StartupSource.StartupFolderMachine, StartupSource.StartupFolderUser];

    /// <summary>Machine-wide startup sources only (used when the watcher runs as LOCAL SERVICE / SYSTEM so per-user hives stay isolated, T16).</summary>
    public static IReadOnlyList<StartupSource> MachineSources { get; } =
        [StartupSource.RunKeyMachine, StartupSource.RunKey32, StartupSource.StartupFolderMachine];

    public static ReaderResult<IReadOnlyList<StartupItem>> Read(IRegistryReader registry, IDirectoryLister startupFolders, string? profileDir = null)
    {
        var r = ReadDetailed(registry, startupFolders, profileDir);
        return new ReaderResult<IReadOnlyList<StartupItem>>(r.Status, r.Items);
    }

    public static StartupReadResult ReadDetailed(IRegistryReader registry, IDirectoryLister startupFolders, string? profileDir = null, bool includeUserSources = true)
    {
        var items = new List<StartupItem>();
        var statuses = new Dictionary<StartupSource, SourceStatus>
        {
            [StartupSource.ScheduledTaskLogon] = SourceStatus.NotAvailable,
            [StartupSource.ServiceAuto] = SourceStatus.NotAvailable,
        };

        // StartupApproved lives in the native hive view; the 32-bit Run key's approvals are under "Run32".
        statuses[StartupSource.RunKeyMachine] = ReadRun(registry, items, StartupSource.RunKeyMachine, RegistryHive.LocalMachine, RegistryView.Registry64, "Run", profileDir);
        statuses[StartupSource.RunKey32] = ReadRun(registry, items, StartupSource.RunKey32, RegistryHive.LocalMachine, RegistryView.Registry32, "Run32", profileDir);
        statuses[StartupSource.StartupFolderMachine] = ReadFolder(registry, startupFolders, items, StartupSource.StartupFolderMachine, true, RegistryHive.LocalMachine, profileDir);

        if (includeUserSources)
        {
            statuses[StartupSource.RunKeyUser] = ReadRun(registry, items, StartupSource.RunKeyUser, RegistryHive.CurrentUser, RegistryView.Registry64, "Run", profileDir);
            statuses[StartupSource.StartupFolderUser] = ReadFolder(registry, startupFolders, items, StartupSource.StartupFolderUser, false, RegistryHive.CurrentUser, profileDir);
        }
        else
        {
            statuses[StartupSource.RunKeyUser] = SourceStatus.NotAvailable;
            statuses[StartupSource.StartupFolderUser] = SourceStatus.NotAvailable;
        }

        var read = statuses.Values.Any(s => s == SourceStatus.Ok);
        var status = read ? SourceStatus.Ok : statuses.Values.Any(s => s == SourceStatus.AccessDenied) ? SourceStatus.AccessDenied : SourceStatus.NotAvailable;
        return new StartupReadResult(status, items, statuses);
    }

    private static SourceStatus ReadRun(IRegistryReader reg, List<StartupItem> items, StartupSource source, RegistryHive hive, RegistryView view, string approvedName, string? profileDir)
    {
        var names = reg.ValueNames(hive, view, RunKey);
        if (names.Status == SourceStatus.NotAvailable) return SourceStatus.Ok; // key absent (IRegistryReader's meaning of NotAvailable): no entries here
        if (names.Status != SourceStatus.Ok) return names.Status;
        var result = SourceStatus.Ok;
        foreach (var raw in names.Data)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue; // the unnamed default value is not a startup entry
            var command = reg.ReadString(hive, view, RunKey, raw).Data;
            items.Add(Make(source, raw, command is null ? null : PathPrivacy.Sanitize(command, profileDir),
                Enabled(reg, hive, approvedName, raw, ref result), profileDir));
        }
        return result;
    }

    private static SourceStatus ReadFolder(IRegistryReader reg, IDirectoryLister dirs, List<StartupItem> items, StartupSource source, bool machine, RegistryHive hive, string? profileDir)
    {
        var files = dirs.StartupFileNames(machine);
        if (files.Status != SourceStatus.Ok) return files.Status;
        var result = SourceStatus.Ok;
        foreach (var file in files.Data)
        {
            if (string.IsNullOrWhiteSpace(file) || file.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
            items.Add(Make(source, file, null, Enabled(reg, hive, "StartupFolder", file, ref result), profileDir));
        }
        return result;
    }

    private static StartupItem Make(StartupSource source, string rawName, string? command, bool? enabled, string? profileDir)
    {
        var name = EventTimeline.Cap(PathPrivacy.Sanitize(rawName, profileDir));
        return new StartupItem(StartupItem.MakeId(source, name), source, name, command is null ? null : EventTimeline.Cap(command), enabled, null);
    }

    /// <summary>
    /// First byte of the StartupApproved blob: only the documented values map (02 and 06 = enabled, 03 = disabled). Anything else, including 0x01
    /// (seen once on the dev PC, never verified), 0x00, 0x04 and a missing/empty record, is null = unknown; null is not "disabled".
    /// </summary>
    private static bool? Enabled(IRegistryReader reg, RegistryHive hive, string approvedSubKey, string valueName, ref SourceStatus sourceStatus)
    {
        var b = reg.ReadBytes(hive, RegistryView.Registry64, $@"{ApprovedKey}\{approvedSubKey}", valueName);
        // NotAvailable = no approval record (unknown state, fine). A denied/failed read means the state is unknown for a reason: the source is incomplete.
        if (b.Status is SourceStatus.AccessDenied or SourceStatus.ReadError && sourceStatus == SourceStatus.Ok) sourceStatus = b.Status;
        if (b is not { Status: SourceStatus.Ok, Data.Length: > 0 }) return null;
        return b.Data[0] switch { 0x02 or 0x06 => true, 0x03 => false, _ => null };
    }
}
