using System.Reflection.PortableExecutable;
using System.Text;
using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Updater;

/// <summary>PE load boundary for the signed, development-only native engine and its explicitly loaded SQLite module.</summary>
internal static class NativeHostImagePolicy
{
    public const string SqliteMember = "e_sqlite3.dll";
    public const long MaxImageBytes = 64 * 1024 * 1024;

    private static readonly HashSet<string> SystemImports = new(StringComparer.OrdinalIgnoreCase)
    {
        "advapi32.dll", "bcrypt.dll", "crypt32.dll", "iphlpapi.dll", "kernel32.dll", "ncrypt.dll",
        "ole32.dll", "secur32.dll", "user32.dll", "ws2_32.dll",
        "api-ms-win-crt-convert-l1-1-0.dll", "api-ms-win-crt-heap-l1-1-0.dll", "api-ms-win-crt-locale-l1-1-0.dll",
        "api-ms-win-crt-math-l1-1-0.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "api-ms-win-crt-stdio-l1-1-0.dll",
        "api-ms-win-crt-string-l1-1-0.dll", "api-ms-win-crt-time-l1-1-0.dll",
    };

    public static bool IsActivationMember(string name) => name is AppPaths.EngineHostExeName or SqliteMember;

    public static void Verify(Stream image, TrustArchitecture architecture, bool sqlite)
    {
        if (image.Length is < 512 or > MaxImageBytes) throw new InvalidDataException("Invalid native activation image length.");
        try
        {
            using var pe = new PEReader(image, PEStreamOptions.LeaveOpen);
            var headers = pe.PEHeaders;
            var header = headers.PEHeader ?? throw new InvalidDataException("Missing native PE headers.");
            var machine = architecture == TrustArchitecture.X64 ? Machine.Amd64 : Machine.Arm64;
            if (header.Magic != PEMagic.PE32Plus || headers.CoffHeader.Machine != machine || headers.CorHeader is not null
                || header.CorHeaderTableDirectory.Size != 0 || header.DelayImportTableDirectory.Size != 0
                || header.BoundImportTableDirectory.Size != 0 || headers.IsDll != sqlite)
                throw new InvalidDataException("Unsupported architecture, managed image, or alternate native import table.");

            if (!sqlite)
            {
                var config = pe.GetSectionData(header.LoadConfigTableDirectory.RelativeVirtualAddress).GetReader();
                if (header.LoadConfigTableDirectory.Size < 80 || config.Length < 80 || config.ReadUInt32() < 80)
                    throw new InvalidDataException("Native engine load configuration is missing.");
                config.Offset = 78; // IMAGE_LOAD_CONFIG_DIRECTORY64.DependentLoadFlags.
                if (config.ReadUInt16() != 0x0800 || !HasNativeRuntimeExport(pe, header.ExportTableDirectory))
                    throw new InvalidDataException("Native engine lacks the static runtime marker or System32-only loader flag.");
            }

            var imports = pe.GetSectionData(header.ImportTableDirectory.RelativeVirtualAddress).GetReader();
            for (var index = 0; index < Math.Min(header.ImportTableDirectory.Size / 20, 64); index++)
            {
                var thunk = imports.ReadInt32();
                var stamp = imports.ReadInt32();
                var forwarders = imports.ReadInt32();
                var name = imports.ReadInt32();
                var firstThunk = imports.ReadInt32();
                if ((thunk | stamp | forwarders | name | firstThunk) == 0) return;
                if (stamp != 0 || forwarders != 0 || !SystemImports.Contains(ReadAscii(pe, name)))
                    throw new InvalidDataException("Native image imports a library outside the reviewed Windows allowlist.");
            }
            throw new InvalidDataException("Native import table is missing its terminator.");
        }
        catch (BadImageFormatException ex) { throw new InvalidDataException("Malformed native activation image.", ex); }
        catch (ArgumentOutOfRangeException ex) { throw new InvalidDataException("Invalid native image address.", ex); }
    }

    private static bool HasNativeRuntimeExport(PEReader pe, DirectoryEntry exports)
    {
        if (exports.Size < 40) return false;
        var table = pe.GetSectionData(exports.RelativeVirtualAddress).GetReader();
        table.Offset = 24; // IMAGE_EXPORT_DIRECTORY.NumberOfNames.
        var count = table.ReadInt32();
        _ = table.ReadInt32();
        var namesRva = table.ReadInt32();
        if (count is < 1 or > 32) return false;
        var names = pe.GetSectionData(namesRva).GetReader();
        for (var i = 0; i < count; i++)
            if (ReadAscii(pe, names.ReadInt32()) == "DotNetRuntimeDebugHeader") return true;
        return false;
    }

    private static string ReadAscii(PEReader pe, int address)
    {
        var input = pe.GetSectionData(address).GetReader();
        Span<byte> name = stackalloc byte[128];
        for (var i = 0; i < Math.Min(input.Length, name.Length); i++)
        {
            var next = input.ReadByte();
            if (next == 0) return Encoding.ASCII.GetString(name[..i]);
            if (next > 127) break;
            name[i] = next;
        }
        throw new InvalidDataException("Invalid native import or export name.");
    }
}
