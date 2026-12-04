using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

/// <summary>
/// Proves from the compiled Engine assembly's metadata that no code path in it can reach Windows: it references no registry, service-controller,
/// task-scheduler, process, WMI, network or WinRT assembly, names no type that touches the real file system, registry, processes or native
/// code, and declares no P/Invoke. If this ever fails, a real-system API crept into the engine (M4 forbids it; the real adapter is M6).
/// </summary>
public class EngineIsolationTests
{
    private static readonly string[] AllowedAssemblies =
    [
        "System.Runtime", "System.Collections", "System.Linq", "System.Text.RegularExpressions", "System.Security.Cryptography",
        "System.Memory", "System.Diagnostics.Debug", "System.Runtime.InteropServices", "System.ComponentModel", "System.Collections.Concurrent",
        "Microsoft.Data.Sqlite", "Revifox.Core", "Revifox.Catalog", "Revifox.Ipc", "System.Threading", "System.Text.Json", "System.Runtime.Extensions",
        "System.Private.CoreLib", "System.Data.Common", "System.ComponentModel.Primitives",
    ];

    private static readonly string[] ForbiddenAssemblyFragments =
    [
        "Microsoft.Win32", "ServiceProcess", "TaskScheduler", "System.Management", "System.Diagnostics.Process", "System.Net", "System.Diagnostics.EventLog",
        "Windows.", "WindowsBase", "System.IO.FileSystem", "System.DirectoryServices", "System.Security.Principal.Windows", "System.IO.Pipes",
    ];

    private static readonly string[] ForbiddenTypes =
    [
        "Microsoft.Win32.Registry", "Microsoft.Win32.RegistryKey", "System.IO.File", "System.IO.Directory", "System.IO.FileInfo", "System.IO.DirectoryInfo",
        "System.IO.FileStream", "System.Diagnostics.Process", "System.Diagnostics.ProcessStartInfo", "System.ServiceProcess.ServiceController",
        "System.Reflection.Assembly", "System.Activator", "System.Runtime.InteropServices.Marshal", "System.Runtime.InteropServices.NativeLibrary",
        "System.Runtime.InteropServices.DllImportAttribute", "System.Net.Http.HttpClient", "System.Net.Sockets.Socket",
    ];

    private static MetadataReader Reader(PEReader pe) => pe.GetMetadataReader();

    private static PEReader OpenEngine() => new(File.OpenRead(typeof(Executor).Assembly.Location));

    [Fact]
    public void The_engine_assembly_references_only_an_allow_list_of_assemblies_and_none_that_reach_windows()
    {
        using var pe = OpenEngine();
        var r = Reader(pe);
        var refs = r.AssemblyReferences.Select(h => r.GetString(r.GetAssemblyReference(h).Name)).ToList();
        Assert.NotEmpty(refs);
        Assert.All(refs, name =>
        {
            Assert.DoesNotContain(ForbiddenAssemblyFragments, f => name.Contains(f, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(name, AllowedAssemblies);
        });
    }

    [Fact]
    public void The_engine_assembly_names_no_type_that_touches_the_registry_files_processes_services_or_native_code()
    {
        using var pe = OpenEngine();
        var r = Reader(pe);
        var typeRefs = r.TypeReferences.Select(h => r.GetTypeReference(h)).Select(t => r.GetString(t.Namespace) + "." + r.GetString(t.Name)).ToList();
        Assert.Contains("Revifox.Catalog.Operation", typeRefs); // sanity: the scan really reads the references
        Assert.All(typeRefs, t =>
        {
            Assert.DoesNotContain(t, ForbiddenTypes);
            Assert.False(t.StartsWith("Microsoft.Win32.", StringComparison.Ordinal) || t.StartsWith("System.ServiceProcess.", StringComparison.Ordinal)
                || t.StartsWith("System.Management.", StringComparison.Ordinal), t);
        });
    }

    [Fact]
    public void The_engine_assembly_declares_no_pinvoke_and_no_native_imports()
    {
        using var pe = OpenEngine();
        var r = Reader(pe);
        Assert.Equal(0, r.GetTableRowCount(TableIndex.ModuleRef));   // modules named by DllImport
        Assert.Equal(0, r.GetTableRowCount(TableIndex.ImplMap));     // P/Invoke method imports
    }

    [Fact]
    public void Every_adapter_in_the_engine_is_the_fake_or_the_unavailable_stub()
    {
        var adapters = typeof(Executor).Assembly.GetTypes().Where(t => typeof(ISystemAdapter).IsAssignableFrom(t) && t.IsClass).Select(t => t.Name).Order().ToList();
        Assert.Equal(["FakeSystemAdapter", "RealAdapterUnavailable"], adapters);
    }

    [Fact]
    public void Normal_engine_builds_exclude_any_sandbox_validation_path()
    {
        var sandboxTypes = typeof(Executor).Assembly.GetTypes()
            .Where(t => t.Name.Contains("Sandbox", StringComparison.OrdinalIgnoreCase))
            .ToList();
        Assert.Empty(sandboxTypes);
    }
}
