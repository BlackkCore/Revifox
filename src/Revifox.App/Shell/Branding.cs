using System.ComponentModel;
using System.Diagnostics;

namespace Revifox.App.Shell;

/// <summary>The one place for the owner's credits and links. README.md repeats them; a test keeps the two in step.</summary>
public static class Branding
{
    public const string Credits = "© 2026 BlackCore · Founder and owner: Zekky · Community: BlackCore · Optimize with proof.";
    public const string CommunityWebsiteUrl = "https://blackkcore.pages.dev/";
    public const string TelegramUrl = "https://t.me/B1ackCore";

    /// <summary>Empty until the owner provides one; About then says "Coming soon".</summary>
    public static readonly string ProductWebsiteUrl = "";

    /// <summary>The repository whose GitHub Releases the updater checks (E7). A fork sets its own, or "" to keep the updater inactive.</summary>
    public static readonly string GitHubRepositoryUrl = "https://github.com/BlackkCore/Revifox";

    /// <summary>
    /// Trusted Authenticode publisher SHA-256 thumbprints used to verify downloaded release installers before launch.
    /// Kept in sync with <c>EngineHostTrustConfig.ProductionPublisherThumbprints</c> (verified by a unit test).
    /// </summary>
    public static readonly IReadOnlyList<string> ProductionPublisherThumbprints =
        ["19A7BB9C5782788CF60655CC4849EBD9E14D424AADFB0D7745291C87D95DC28C"];
}

public static class WebLinks
{
    /// <summary>Opens an https address in the default browser. Anything else is refused, because the shell would run it.</summary>
    public static bool Open(string url)
    {
        if (!url.StartsWith("https://", StringComparison.Ordinal)) return false;
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })?.Dispose();
            return true;
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException) { return false; } // no browser: About shows the address as text
    }
}
