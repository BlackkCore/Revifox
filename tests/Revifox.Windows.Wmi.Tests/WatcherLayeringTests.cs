using System.Xml.Linq;

namespace Revifox.Windows.Wmi.Tests;

/// <summary>Gate G3: WMI fails under Native AOT, so the watcher's reference closure must never reach the WMI assembly.</summary>
public class WatcherLayeringTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln"))) dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Revifox.sln not found above " + AppContext.BaseDirectory);
    }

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

    [Fact]
    public void Watcher_closure_does_not_reach_wmi_assembly_or_system_management()
    {
        var (projects, packages) = Closure(Path.Combine(RepoRoot(), "src", "Revifox.Watcher", "Revifox.Watcher.csproj"));

        Assert.Contains(projects, p => p.EndsWith("Revifox.Core.csproj", StringComparison.OrdinalIgnoreCase)); // closure was really walked
        Assert.DoesNotContain(projects, p => Path.GetFileNameWithoutExtension(p).Equals("Revifox.Windows.Wmi", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(packages, p => p.StartsWith("System.Management", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Wmi_assembly_is_not_marked_aot_compatible()
    {
        var doc = XDocument.Load(Path.Combine(RepoRoot(), "src", "Revifox.Windows.Wmi", "Revifox.Windows.Wmi.csproj"));
        Assert.DoesNotContain(doc.Descendants("IsAotCompatible"), _ => true);
    }
}
