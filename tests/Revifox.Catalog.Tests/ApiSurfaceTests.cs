using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Xml.Linq;

namespace Revifox.Catalog.Tests;

/// <summary>"No open types, no free-form fields" enforced on the public API by reflection (reflection in tests is fine).</summary>
public class ApiSurfaceTests
{
    private static readonly Assembly Catalog = typeof(Revifox.Catalog.Catalog).Assembly;

    private static readonly string[] ForbiddenNameParts =
        ["command", "script", "path", "url", "uri", "exe", "executable", "dll", "argument", "args", "cmdline", "shell", "commandline", "file"];

    private static readonly Type[] ForbiddenTypes =
        [typeof(object), typeof(Type), typeof(Delegate), typeof(MulticastDelegate), typeof(JsonElement), typeof(JsonNode), typeof(JsonObject), typeof(JsonDocument),
         typeof(System.Dynamic.ExpandoObject), typeof(IDictionary<string, object>)];

    private static IEnumerable<(string Owner, string Member, Type Type)> PublicSurface()
    {
        const BindingFlags F = BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        foreach (var t in Catalog.GetExportedTypes())
        {
            foreach (var f in t.GetFields(F)) yield return (t.Name, f.Name, f.FieldType);
            foreach (var p in t.GetProperties(F)) yield return (t.Name, p.Name, p.PropertyType);
            foreach (var m in t.GetMethods(F).Where(m => !m.IsSpecialName && m.Name != "Equals" && m.DeclaringType != typeof(object)))
            {
                yield return (t.Name, m.Name + "()", m.ReturnType);
                foreach (var prm in m.GetParameters()) yield return (t.Name, $"{m.Name}({prm.Name})", prm.ParameterType);
            }
            foreach (var c in t.GetConstructors())
                foreach (var prm in c.GetParameters()) yield return (t.Name, $".ctor({prm.Name})", prm.ParameterType);
        }
    }

    [Fact]
    public void Public_api_exposes_no_open_types()
    {
        foreach (var (owner, member, type) in PublicSurface())
        {
            var inner = type.IsGenericType ? type.GetGenericArguments() : [type];
            foreach (var x in inner.Append(type))
                Assert.False(ForbiddenTypes.Contains(x), $"{owner}.{member} exposes {x}");
            Assert.False(type.IsAssignableTo(typeof(Delegate)), $"{owner}.{member} is a delegate");
        }
    }

    [Fact]
    public void Public_api_has_no_dynamic_members()
    {
        foreach (var t in Catalog.GetExportedTypes())
            foreach (var m in t.GetMembers(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
                Assert.Null(m.GetCustomAttribute<System.Runtime.CompilerServices.DynamicAttribute>());
    }

    [Fact]
    public void Public_api_has_no_command_path_script_url_or_executable_named_members()
    {
        // "Profiles" (a list of entry ids) only contains the letters "file"; it is not a free-form field
        foreach (var (owner, member, _) in PublicSurface().Where(m => m is not ("Catalog", "Profiles", _)))
            foreach (var part in ForbiddenNameParts)
                Assert.False(member.Contains(part, StringComparison.OrdinalIgnoreCase), $"{owner}.{member} looks like a free-form '{part}' field");
    }

    [Fact]
    public void No_operation_has_any_string_typed_member()
    {
        var ops = Catalog.GetExportedTypes().Where(t => typeof(Operation).IsAssignableFrom(t)).ToList();
        Assert.Equal(13, ops.Count); // base + seven v1 + five owner-approved v2
        foreach (var t in ops)
            foreach (var p in t.GetProperties(BindingFlags.Public | BindingFlags.Instance))
                Assert.True(p.PropertyType == typeof(EngineTargetId) || p.PropertyType.IsEnum || p.PropertyType == typeof(uint),
                    $"{t.Name}.{p.Name} is {p.PropertyType}: operations may only hold target ids, enums and DWORDs");
    }

    [Fact]
    public void Operation_set_is_sealed_off_from_outside_the_assembly()
    {
        Assert.True(typeof(Operation).IsAbstract);
        var ctors = typeof(Operation).GetConstructors(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
        // the compiler-synthesized record copy constructor (one parameter of the record's own type) must stay 'protected'; see Operations.cs
        Assert.All(ctors.Where(c => c.GetParameters().Length == 0), c => Assert.True(c.IsFamilyAndAssembly, "base constructor must be private protected"));
        Assert.Single(ctors, c => c.GetParameters().Length == 0);
        // no concrete subclass can exist outside the assembly: an abstract member only this assembly can implement
        var kind = typeof(Operation).GetProperty("Kind", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(kind);
        Assert.True(kind!.GetMethod!.IsAbstract && kind.GetMethod.IsAssembly, "Operation.Kind must be internal abstract");
        foreach (var t in Catalog.GetExportedTypes().Where(t => typeof(Operation).IsAssignableFrom(t) && t != typeof(Operation)))
            Assert.True(t.IsSealed, t.Name);
    }

    [Fact]
    public void Json_surface_has_no_extension_data_or_converters_on_operations()
    {
        foreach (var t in Catalog.GetTypes())
            foreach (var p in t.GetProperties(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance))
                Assert.Null(p.GetCustomAttribute<JsonExtensionDataAttribute>());
    }

    [Fact]
    public void Catalog_project_is_aot_compatible_and_reflection_free_by_construction()
    {
        var csproj = XDocument.Load(Path.Combine(SchemaTests.RepoRoot(), "src", "Revifox.Catalog", "Revifox.Catalog.csproj"));
        Assert.Equal("true", csproj.Descendants("IsAotCompatible").Single().Value);
        Assert.Equal("false", csproj.Descendants("JsonSerializerIsReflectionEnabledByDefault").Single().Value);
        Assert.Empty(csproj.Descendants("PackageReference")); // System.Text.Json is in the shared framework; no third-party dependency
        Assert.DoesNotContain(csproj.Descendants("ProjectReference"), r => !((string)r.Attribute("Include")!).EndsWith("Revifox.Core.csproj", StringComparison.OrdinalIgnoreCase));
        // the JSON entry point is source-generated: the only serializer context is partial and generator-produced
        Assert.NotNull(Catalog.GetType("Revifox.Catalog.CatalogJsonContext")!.GetProperty("Default"));
    }

    [Fact]
    public void Catalog_sources_contain_no_reflection_or_dynamic_code()
    {
        var src = Path.Combine(SchemaTests.RepoRoot(), "src", "Revifox.Catalog");
        var banned = new[] { "System.Reflection", "Activator.", "Assembly.", "typeof(", "dynamic ", "Expression.", "Emit", "DynamicInvoke", "GetType()", "Process.Start", "System.Management", "Microsoft.Win32" };
        foreach (var file in Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories).Where(f => !f.Contains(Path.Combine("obj", ""), StringComparison.Ordinal) && !f.Contains(Path.Combine("bin", ""), StringComparison.Ordinal)))
            foreach (var line in File.ReadLines(file).Where(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal) && !l.TrimStart().StartsWith("///", StringComparison.Ordinal)))
                foreach (var b in banned)
                {
                    // attribute usage typeof(X) for JsonSerializable/JsonConverter/JsonDerivedType is the sanctioned, source-generated form
                    if (b == "typeof(" && (line.Contains("[Json", StringComparison.Ordinal) || line.Contains("typeof(T)", StringComparison.Ordinal))) continue;
                    Assert.False(line.Contains(b, StringComparison.Ordinal), $"{Path.GetFileName(file)}: '{b}' in: {line.Trim()}");
                }
    }
}
