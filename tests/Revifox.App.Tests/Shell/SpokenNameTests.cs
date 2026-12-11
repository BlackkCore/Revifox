using System.Text.RegularExpressions;
using System.Windows.Automation.Peers;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Shell;

namespace Revifox.App.Tests.Shell;

/// <summary>P8-I08: nothing a screen reader walks through may be named after the code behind it.</summary>
public sealed class SpokenNameTests
{
    // A record's default text, a namespace-qualified type, or a bare view-model type name.
    private static readonly Regex CodeShaped = new(@"^\w+ \{ .*\}$|Revifox\.[A-Z]\w+\.|^\w+(Row|Model|Card|Line|Item|Choice|Step|View)$", RegexOptions.Singleline);

    private static void Walk(AutomationPeer peer, HashSet<string> found, int depth = 0)
    {
        if (peer.GetName() is { Length: > 0 } name && CodeShaped.IsMatch(name)) found.Add(name.Length > 90 ? name[..90] : name);
        if (depth < 60) foreach (var child in peer.GetChildren() ?? []) Walk(child, found, depth + 1);
    }

    [Fact]
    public void No_page_reads_a_type_name_aloud_in_either_language()
    {
        var found = new HashSet<string>();
        WpfHost.Invoke(() =>
        {
            foreach (var culture in new[] { ShellFx.En, ShellFx.Fa })
            {
                var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, culture, ThemeVariant.Light, UiMode.Advanced);
                foreach (var key in ShellFx.ScreenKeys)
                {
                    window.Model.Go(key);
                    var root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
                    Walk(UIElementAutomationPeer.CreatePeerForElement(root) ?? new FrameworkElementAutomationPeer(root), found);
                }
            }
        });
        Assert.True(found.Count == 0, string.Join("\n", found.Order()));
    }
}
