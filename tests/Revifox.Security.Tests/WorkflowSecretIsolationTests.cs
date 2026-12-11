using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace Revifox.Security.Tests;

/// <summary>Signing keys are GitHub environment secrets, so the workflow files are part of the trust boundary.</summary>
public sealed class WorkflowSecretIsolationTests
{
    private static string Repo([CallerFilePath] string here = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", ".."));

    private static IEnumerable<(string Name, string Text)> Workflows() =>
        Directory.GetFiles(Path.Combine(Repo(), ".github", "workflows"), "*.yml").Select(f => (Path.GetFileName(f), File.ReadAllText(f).Replace("\r\n", "\n")));

    [Fact]
    public void Every_action_is_pinned_to_a_commit()
    {
        foreach (var (name, text) in Workflows())
            foreach (Match use in Regex.Matches(text, @"uses:\s*(\S+)"))
                Assert.True(Regex.IsMatch(use.Groups[1].Value, "@[0-9a-f]{40}$"), name + ": " + use.Groups[1].Value);
    }

    [Fact]
    public void A_secret_is_reachable_only_from_a_gated_job_on_main_in_its_own_environment()
    {
        var holders = 0;
        foreach (var (name, text) in Workflows())
        {
            Assert.DoesNotContain("pull_request_target", text);
            Assert.DoesNotContain("secrets: inherit", text);
            if (!text.Contains("secrets.")) continue;
            Assert.DoesNotContain("pull_request", text);
            Assert.DoesNotContain("secrets.", text.Split("\njobs:\n")[0]); // never at workflow level
            foreach (var job in Regex.Split(text.Split("\njobs:\n")[1], @"(?m)^(?=  [\w-]+:$)").Where(j => j.Contains("secrets.")))
            {
                holders++;
                Assert.Contains("\n    if: github.ref == 'refs/heads/main' && vars.SIGNING_ENABLED == 'true'\n", job);
                Assert.Matches(@"\n    environment: (release-signing|catalog-signing|catalog-freshness|checkpoint-renewal)\n", job);
                // The root of the fix list is never reachable from a scheduled, unreviewed environment.
                if (job.Contains("secrets.CATALOG_ROOT_PRIVATE_KEY")) { Assert.Contains("environment: catalog-signing\n", job); Assert.DoesNotContain("schedule:", text); }
            }
        }
        Assert.Equal(4, holders);
    }
}
