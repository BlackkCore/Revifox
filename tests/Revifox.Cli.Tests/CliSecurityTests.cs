using System.Reflection;

namespace Revifox.Cli.Tests;

/// <summary>
/// Pins plan decision A1 / threat T18: the command line has no way to apply. It never references the real Windows adapter or the Windows quarantine, has no verb that changes anything,
/// and its source never leaves preview mode.
/// </summary>
public sealed class CliSecurityTests
{
    private static readonly string[] Forbidden = ["Revifox.Engine.Windows", "Revifox.Quarantine.Windows", "Revifox.Quarantine", "Revifox.WinGet"];

    private static string RepoFile(params string[] parts)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "Revifox.sln"))) return Path.Combine([dir.FullName, .. parts]);
        throw new InvalidOperationException("repository root not found");
    }

    [Fact]
    public void Cli_project_does_not_reference_the_real_adapter_or_the_quarantine()
    {
        var csproj = File.ReadAllText(RepoFile("src", "Revifox.Cli", "Revifox.Cli.csproj"));
        var references = System.Text.RegularExpressions.Regex.Matches(csproj, "ProjectReference Include=\"([^\"]+)\"").Select(m => Path.GetFileNameWithoutExtension(m.Groups[1].Value)).ToList();
        Assert.NotEmpty(references);
        Assert.DoesNotContain(references, r => Forbidden.Contains(r));
    }

    [Fact]
    public void Cli_assembly_closure_does_not_reach_the_real_adapter_or_the_quarantine()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var queue = new Queue<Assembly>([typeof(CliApp).Assembly]);
        while (queue.Count > 0)
        {
            foreach (var reference in queue.Dequeue().GetReferencedAssemblies())
            {
                if (reference.Name is null || !seen.Add(reference.Name) || !reference.Name.StartsWith("Revifox", StringComparison.Ordinal)) continue;
                queue.Enqueue(Assembly.Load(reference));
            }
        }
        Assert.Contains("Revifox.Engine", seen); // the closure walk really ran
        Assert.DoesNotContain(seen, n => Forbidden.Contains(n));
    }

    [Fact]
    public void Cli_has_no_apply_verb_and_an_apply_attempt_is_a_usage_error()
    {
        string[] mutating = ["apply", "fix", "undo", "revert", "install", "upgrade", "uninstall", "remove", "clean", "run"];
        Assert.DoesNotContain(CliApp.Verbs, v => mutating.Contains(v));
        foreach (var verb in mutating)
        {
            var output = new StringWriter();
            var services = new CliServices(_ => null, () => throw new InvalidOperationException(), _ => throw new InvalidOperationException());
            Assert.Equal(1, new CliApp(output, new StringWriter(), services).Run([verb, "--entries", "x"], TestContext.Current.CancellationToken));
            Assert.Equal("", output.ToString());
        }
    }

    [Fact]
    public void Cli_source_never_leaves_preview_mode()
    {
        var sources = Directory.EnumerateFiles(RepoFile("src", "Revifox.Cli"), "*.cs", SearchOption.AllDirectories).Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"));
        foreach (var file in sources)
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain("ExplicitOptIn", text);
            Assert.DoesNotContain("DryRun = false", text);
            Assert.DoesNotContain("ChangeRunner", text);
            Assert.DoesNotContain("RealAdapter", text);
        }
    }
}
