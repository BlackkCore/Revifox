using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Revifox.Windows.Security;

public sealed record DllHardeningResult(
    bool DefaultDirectoriesRestricted,
    bool CwdRemovedFromSearchOrder,
    bool SqliteResolverRegistered,
    string? ResolvedSqlitePath);

/// <summary>
/// Mitigates DLL planting and search-order hijacking (threat T4, spec §21, M7-2).
/// Restricts Win32 DLL loading to the application directory and System32 (never CWD, PATH, or ProgramData),
/// and pins <c>e_sqlite3.dll</c> resolution strictly inside <see cref="AppContext.BaseDirectory"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public static partial class NativeDllHardening
{
    private const uint LoadLibrarySearchApplicationDir = 0x00000200;
    private const uint LoadLibrarySearchSystem32 = 0x00000800;
    private const uint LoadLibrarySearchSafe = LoadLibrarySearchApplicationDir | LoadLibrarySearchSystem32;

    private static readonly object Sync = new();
    private static DllHardeningResult? _applied;

    /// <summary>Applies safe DLL search-order restrictions idempotently for the current process.</summary>
    public static DllHardeningResult Apply(Assembly? sqliteProviderAssembly = null)
    {
        lock (Sync)
        {
            if (_applied is not null) return _applied;

            var dirsOk = SetDefaultDllDirectories(LoadLibrarySearchSafe);
            var cwdOk = SetDllDirectory("");
            var resolved = ResolveSqliteLibraryPath(AppContext.BaseDirectory);
            var resolverRegistered = false;

            if (sqliteProviderAssembly is not null)
            {
                try
                {
                    NativeLibrary.SetDllImportResolver(sqliteProviderAssembly, ResolveSqlite);
                    resolverRegistered = true;
                }
                catch (InvalidOperationException)
                {
                    // Resolver already registered for this assembly.
                    resolverRegistered = true;
                }
            }

            _applied = new DllHardeningResult(dirsOk, cwdOk, resolverRegistered, resolved);
            return _applied;
        }
    }

    /// <summary>
    /// Resolves <c>e_sqlite3.dll</c> strictly inside <paramref name="baseDirectory"/> (either directly beside the
    /// executable in published layouts or under <c>runtimes\win-&lt;arch&gt;\native</c> in build outputs).
    /// Refuses reparse points and any path outside <paramref name="baseDirectory"/>; never searches CWD, PATH, or ProgramData.
    /// </summary>
    public static string? ResolveSqliteLibraryPath(string baseDirectory)
    {
        if (string.IsNullOrWhiteSpace(baseDirectory)) return null;
        string fullBase;
        try { fullBase = Path.GetFullPath(baseDirectory); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return null; }

        if (!Directory.Exists(fullBase) || !DirectoryAclGuard.VerifyNoReparsePointsInPath(fullBase).IsCompliant)
            return null;

        var archFolder = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.Arm64 => "win-arm64",
            Architecture.X86 => "win-x86",
            _ => "win-x64",
        };

        string[] candidates =
        [
            Path.Combine(fullBase, "e_sqlite3.dll"),
            Path.Combine(fullBase, "runtimes", archFolder, "native", "e_sqlite3.dll"),
        ];

        foreach (var candidate in candidates)
        {
            if (!File.Exists(candidate)) continue;
            if (!Revifox.Core.AppPaths.IsPathUnderRoot(candidate, fullBase)) continue;
            if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(candidate).IsCompliant) continue;
            return candidate;
        }

        return null;
    }

    private static nint ResolveSqlite(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (!libraryName.Equals("e_sqlite3", StringComparison.OrdinalIgnoreCase)
            && !libraryName.Equals("e_sqlite3.dll", StringComparison.OrdinalIgnoreCase))
        {
            return nint.Zero;
        }

        var pinned = ResolveSqliteLibraryPath(AppContext.BaseDirectory);
        if (pinned is null)
            throw new DllNotFoundException("Pinned e_sqlite3.dll was not found inside the application directory.");

        return NativeLibrary.Load(pinned);
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetDefaultDllDirectories(uint directoryFlags);

    [LibraryImport("kernel32.dll", EntryPoint = "SetDllDirectoryW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetDllDirectory(string lpPathName);
}
