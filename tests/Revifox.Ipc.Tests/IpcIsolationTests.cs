using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using Revifox.Ipc.Server;

namespace Revifox.Ipc.Tests;

/// <summary>
/// The Engine isolation test proves the engine's own code cannot reach Windows, and it allow-lists the Ipc assembly. This pins what that
/// allow-list admits: the Ipc assembly's native surface is exactly six read-only identity calls (plus CloseHandle), and it names no registry,
/// service, process-start, WMI, network, file or directory API.
/// </summary>
public class IpcIsolationTests
{
    private static PEReader Open() => new(File.OpenRead(typeof(IpcSession).Assembly.Location));

    [Fact]
    public void The_native_surface_is_exactly_the_six_identity_lookups_and_closehandle()
    {
        using var pe = Open();
        var r = pe.GetMetadataReader();
        var modules = r.GetTableRowCount(TableIndex.ModuleRef) == 0 ? [] : Enumerable.Range(1, r.GetTableRowCount(TableIndex.ModuleRef))
            .Select(i => r.GetString(r.GetModuleReference(MetadataTokens.ModuleReferenceHandle(i)).Name).ToLowerInvariant()).Distinct().Order().ToList();
        Assert.Equal(["advapi32.dll", "kernel32.dll"], modules);

        var imports = r.MethodDefinitions.Select(h => r.GetMethodDefinition(h)).Where(m => m.Attributes.HasFlag(System.Reflection.MethodAttributes.PinvokeImpl))
            .Select(m => r.GetString(m.GetImport().Name)).Distinct().Order().ToList();
        Assert.Equal(
            new[]
            {
                "CloseHandle",
                "GetNamedPipeClientProcessId",
                "GetNamedPipeServerProcessId",
                "GetProcessTimes",
                "GetTokenInformation",
                "OpenProcess",
                "OpenProcessToken",
                "ProcessIdToSessionId",
                "QueryFullProcessImageNameW",
            }.Order(),
            imports);
    }

    [Fact]
    public void The_assembly_references_no_registry_service_process_wmi_network_file_or_directory_api()
    {
        using var pe = Open();
        var r = pe.GetMetadataReader();
        var assemblies = r.AssemblyReferences.Select(h => r.GetString(r.GetAssemblyReference(h).Name)).ToList();
        foreach (var fragment in new[] { "Microsoft.Win32", "ServiceProcess", "TaskScheduler", "System.Management", "System.Diagnostics.Process", "System.Net", "System.Diagnostics.EventLog", "System.IO.FileSystem", "System.DirectoryServices" })
            Assert.DoesNotContain(assemblies, a => a.Contains(fragment, StringComparison.OrdinalIgnoreCase));

        var types = r.TypeReferences.Select(h => r.GetTypeReference(h)).Select(t => r.GetString(t.Namespace) + "." + r.GetString(t.Name)).ToList();
        Assert.Contains("System.IO.Pipes.NamedPipeServerStream", types);   // sanity: the scan reads the references
        string[] forbidden =
        [
            "Microsoft.Win32.Registry", "Microsoft.Win32.RegistryKey", "System.IO.File", "System.IO.Directory", "System.IO.FileInfo", "System.IO.DirectoryInfo",
            "System.IO.FileStream", "System.Diagnostics.Process", "System.Diagnostics.ProcessStartInfo", "System.ServiceProcess.ServiceController",
            "System.Reflection.Assembly", "System.Activator", "System.Net.Http.HttpClient", "System.Net.Sockets.Socket",
        ];
        Assert.DoesNotContain(types, forbidden.Contains);
    }
}
