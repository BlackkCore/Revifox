using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Revifox.Updater;

/// <summary>Product identity read directly from a Windows Installer (<c>.msi</c>) binary's Property table.</summary>
/// <param name="SemVer">The full release version (the installer's RevifoxSemVer property); ProductVersion carries only its numeric core.</param>
public sealed record MsiPackageMetadata(string ProductVersion, string UpgradeCode, string ProductName, string? SemVer = null);

public interface IMsiPackageInspector
{
    bool TryReadMetadata(string msiPath, out MsiPackageMetadata? metadata, out string error);
}

/// <summary>
/// Read-only Windows Installer database inspector using documented Win32 <c>msi.dll</c> APIs (<c>MSIDBOPEN_READONLY</c>).
/// Binds the authenticated release manifest's version and product identity to the actual Authenticode-signed MSI binary
/// so an older signed MSI can never be paired with a newer release manifest.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsMsiPackageInspector : IMsiPackageInspector
{
    private static readonly nint MsiDbOpenReadOnly = nint.Zero;
    private const uint ErrorSuccess = 0;
    private const uint ErrorMoreData = 234;

    public bool TryReadMetadata(string msiPath, out MsiPackageMetadata? metadata, out string error)
    {
        metadata = null;
        error = "";

        if (string.IsNullOrWhiteSpace(msiPath) || !File.Exists(msiPath))
        {
            error = "MSI file does not exist.";
            return false;
        }

        uint dbHandle = 0;
        try
        {
            var openResult = MsiOpenDatabaseW(msiPath, MsiDbOpenReadOnly, out dbHandle);
            if (openResult != ErrorSuccess || dbHandle == 0)
            {
                error = $"MsiOpenDatabaseW failed with Win32 error {openResult}.";
                return false;
            }

            var version = ReadProperty(dbHandle, "ProductVersion");
            var upgradeCode = ReadProperty(dbHandle, "UpgradeCode");
            var productName = ReadProperty(dbHandle, "ProductName") ?? "";

            if (string.IsNullOrWhiteSpace(version) || string.IsNullOrWhiteSpace(upgradeCode))
            {
                error = "MSI Property table is missing ProductVersion or UpgradeCode.";
                return false;
            }

            metadata = new MsiPackageMetadata(version.Trim(), NormalizeGuid(upgradeCode), productName.Trim(), ReadProperty(dbHandle, "RevifoxSemVer")?.Trim());
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ExternalException)
        {
            error = "Failed to inspect MSI metadata: " + ex.GetType().Name;
            return false;
        }
        finally
        {
            if (dbHandle != 0) _ = MsiCloseHandle(dbHandle);
        }
    }

    public static string NormalizeGuid(string raw)
    {
        var trimmed = raw.Trim();
        return Guid.TryParse(trimmed, out var g) ? "{" + g.ToString("D").ToUpperInvariant() + "}" : trimmed.ToUpperInvariant();
    }

    private static string? ReadProperty(uint dbHandle, string propertyName)
    {
        uint viewHandle = 0;
        uint recordHandle = 0;
        try
        {
            // Property names are internal constants ('ProductVersion', 'UpgradeCode', 'ProductName').
            var sql = $"SELECT `Value` FROM `Property` WHERE `Property` = '{propertyName}'";
            if (MsiDatabaseOpenViewW(dbHandle, sql, out viewHandle) != ErrorSuccess || viewHandle == 0)
                return null;
            if (MsiViewExecute(viewHandle, 0) != ErrorSuccess)
                return null;
            if (MsiViewFetch(viewHandle, out recordHandle) != ErrorSuccess || recordHandle == 0)
                return null;

            uint chars = 256;
            var sb = new StringBuilder((int)chars);
            var rc = MsiRecordGetStringW(recordHandle, 1, sb, ref chars);
            if (rc == ErrorMoreData)
            {
                chars += 1;
                sb.EnsureCapacity((int)chars);
                rc = MsiRecordGetStringW(recordHandle, 1, sb, ref chars);
            }
            return rc == ErrorSuccess ? sb.ToString() : null;
        }
        finally
        {
            if (recordHandle != 0) _ = MsiCloseHandle(recordHandle);
            if (viewHandle != 0) _ = MsiCloseHandle(viewHandle);
        }
    }

    [DllImport("msi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiOpenDatabaseW(string szDatabasePath, nint szPersist, out uint phDatabase);

    [DllImport("msi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiDatabaseOpenViewW(uint hDatabase, string szQuery, out uint phView);

    [DllImport("msi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiViewExecute(uint hView, uint hRecord);

    [DllImport("msi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiViewFetch(uint hView, out uint phRecord);

    [DllImport("msi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiRecordGetStringW(uint hRecord, uint iField, StringBuilder szValueBuf, ref uint pcchValueBuf);

    [DllImport("msi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiCloseHandle(uint hAny);
}
