using System.ComponentModel;
using System.Diagnostics;
using System.IO;

namespace Revifox.App.Shell;

/// <summary>The one place for the owner's credits and links. README.md repeats them; a test keeps the two in step.</summary>
public static class Branding
{
    public const string Credits = "© 2026 BlackCore · Founder and owner: Zekky · Community: BlackCore · Optimize with proof.";
    public const string CommunityWebsiteUrl = "https://blackcore.cv/";
    public const string TelegramUrl = "https://t.me/B1ackCore";

    /// <summary>Official Revifox product website.</summary>
    public static readonly string ProductWebsiteUrl = "https://revifox.cv/";

    /// <summary>The repository whose GitHub Releases the updater checks. A fork sets its own, or "" to keep the updater inactive.</summary>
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
    /// <summary>
    /// Starts the shell on an address. Revifox runs as administrator, and whatever the shell starts would inherit that, so when elevated the address is handed to
    /// explorer.exe under the desktop user's normal token; if that is not possible nothing is started (About shows the address as text).
    /// </summary>
    internal static Func<string, bool> Launch { get; set; } = LaunchDeElevated;

    private static bool LaunchDeElevated(string target)
    {
        try
        {
            if (!Revifox.Windows.Security.DirectoryAclGuard.IsCurrentProcessAdministrator())
            {
                Process.Start(new ProcessStartInfo(target) { UseShellExecute = true })?.Dispose();
                return true;
            }
            return Revifox.WinGet.WindowsDualContextWinGetLauncher.TryLaunchAsDesktopUser(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), [target]);
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException) { return false; }
    }

    /// <summary>Opens an https address in the default browser. Anything else is refused, because the shell would run it.</summary>
    public static bool Open(string url)
    {
        if (!url.StartsWith("https://", StringComparison.Ordinal)) return false;
        return Launch(url);
    }

    private const string StoreUriPrefix = "ms-windows-store://pdp/?productid=";

    /// <summary>Opens a verified official Microsoft Store product page via its strict ms-windows-store URI.</summary>
    public static bool OpenMicrosoftStore(string storeUri)
    {
        if (!storeUri.StartsWith(StoreUriPrefix, StringComparison.OrdinalIgnoreCase)) return false;
        var productId = storeUri[StoreUriPrefix.Length..];
        if (productId.Length is < 10 or > 16 || !productId.All(char.IsAsciiLetterOrDigit)) return false;
        return Launch(StoreUriPrefix + productId);
    }
}
