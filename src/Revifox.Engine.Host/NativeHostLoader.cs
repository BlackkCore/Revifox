using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Revifox.Catalog;
using Revifox.Updater;

namespace Revifox.Engine.Host;

[SupportedOSPlatform("windows")]
internal static class NativeHostLoader
{
#if REVIFOX_NATIVE_HOST
    public static bool Enabled => true;
#else
    public static bool Enabled => false;
#endif

    public static TrustArchitecture? Architecture => RuntimeInformation.ProcessArchitecture == RuntimeInformation.OSArchitecture
        ? RuntimeInformation.ProcessArchitecture switch
        {
            System.Runtime.InteropServices.Architecture.X64 => TrustArchitecture.X64,
            System.Runtime.InteropServices.Architecture.Arm64 => TrustArchitecture.Arm64,
            _ => null,
        }
        : null;

    internal static bool RestrictLoading() => !RuntimeFeature.IsDynamicCodeSupported && Architecture is not null && SetDefaultDllDirectories(0x0800);

    // Called after the signed closure is checked, while the shared installation handle blocks publication and removal.
    internal static void LoadSqlite(string install)
    {
        const string leaf = "e_sqlite3.dll";
        var path = Path.Combine(install, NativeHostImagePolicy.SqliteMember.Replace('/', Path.DirectorySeparatorChar));
        using var held = new NativeInstallStorage(true).Read(path, NativeHostImagePolicy.MaxImageBytes, readableByUsers: true);
        if (GetModuleHandle(leaf) != 0) throw new InvalidDataException("SQLite was loaded before native host admission.");
        var module = LoadLibraryEx(path, 0, 0x0800);
        if (module == 0 || GetModuleHandle(leaf) != module) throw new InvalidDataException("Could not load the verified native SQLite module.");
        SQLitePCL.Batteries_V2.Init();
        _ = SQLitePCL.raw.sqlite3_libversion();
        if (GetModuleHandle(leaf) != module) throw new InvalidDataException("SQLite provider did not bind to the admitted module.");
    }

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetDefaultDllDirectories(uint flags);

    [DllImport("kernel32.dll", EntryPoint = "LoadLibraryExW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint LoadLibraryEx(string path, nint file, uint flags);

    [DllImport("kernel32.dll", EntryPoint = "GetModuleHandleW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static extern nint GetModuleHandle(string? name);
}
