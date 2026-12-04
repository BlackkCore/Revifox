using System.Xml.Linq;

namespace Revifox.Catalog.Tests;

/// <summary>The watcher is read-only and Native AOT; the catalog is the engine's input. The watcher must never reach it (threat model: watcher never executes catalog operations).</summary>
public class LayeringTests
{
    private static (List<string> Projects, List<string> Packages) Closure(string rootCsproj)
    {
        var projects = new List<string>();
        var packages = new List<string>();
        var pending = new Stack<string>([Path.GetFullPath(rootCsproj)]);
        while (pending.Count > 0)
        {
            var path = pending.Pop();
            if (projects.Contains(path, StringComparer.OrdinalIgnoreCase)) continue;
            projects.Add(path);
            var doc = XDocument.Load(path);
            packages.AddRange(doc.Descendants("PackageReference").Select(e => (string?)e.Attribute("Include") ?? ""));
            foreach (var r in doc.Descendants("ProjectReference"))
                pending.Push(Path.GetFullPath(Path.Combine(Path.GetDirectoryName(path)!, ((string)r.Attribute("Include")!).Replace('\\', Path.DirectorySeparatorChar))));
        }
        return (projects, packages);
    }

    private static string Csproj(string folder, string name) => Path.Combine(SchemaTests.RepoRoot(), folder, name, name + ".csproj");

    [Fact]
    public void Watcher_closure_does_not_contain_the_catalog()
    {
        var (projects, _) = Closure(Csproj("src", "Revifox.Watcher"));
        Assert.Contains(projects, p => p.EndsWith("Revifox.Core.csproj", StringComparison.OrdinalIgnoreCase)); // the walk really happened
        Assert.DoesNotContain(projects, p => Path.GetFileNameWithoutExtension(p).Equals("Revifox.Catalog", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Catalog_closure_is_core_only_with_no_windows_wmi_or_packages()
    {
        var (projects, packages) = Closure(Csproj("src", "Revifox.Catalog"));
        var names = projects.Select(Path.GetFileNameWithoutExtension).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(["Revifox.Catalog", "Revifox.Core"], names);
        Assert.DoesNotContain(packages, p => p.StartsWith("System.Management", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Catalog_and_its_tests_are_in_the_solution()
    {
        var sln = File.ReadAllText(Path.Combine(SchemaTests.RepoRoot(), "Revifox.sln"));
        Assert.Contains("Revifox.Catalog.csproj", sln, StringComparison.Ordinal);
        Assert.Contains("Revifox.Catalog.Tests.csproj", sln, StringComparison.Ordinal);
    }
}
