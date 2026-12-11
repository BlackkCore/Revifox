using System.Text.RegularExpressions;
using Revifox.Core;

namespace Revifox.Catalog;

/// <summary>
/// The lint contract for <see cref="CatalogEntry.TargetTemplate"/> entries. A shipped catalog names its one startup target with the reserved
/// <see cref="DiscoveredRunPlaceholder"/>; the engine binds it at plan time to a <see cref="StartupTargetToken"/> of an item it enumerated itself (as a
/// <see cref="IsBoundTargetId"/> id), and re-lints the bound single entry naming that id as engine-bound. The placeholder is valid ONLY in an entry whose
/// TargetTemplate is set and only as a DisableStartupEntry target; a token or bound id in any catalog entry is rejected (CAT-TARGET-PLACEHOLDER-MISPLACED).
/// </summary>
public static partial class TemplateTargets
{
    /// <summary>The reserved id a template entry carries until the engine binds a real startup item. Matches the EngineTargetId shape.</summary>
    public const string DiscoveredRunPlaceholder = "discovered-run-entry";

    /// <summary>The reserved id a <see cref="TargetTemplate.SelectedGame"/> entry carries until the engine binds the game the user chose.</summary>
    public const string SelectedGamePlaceholder = "selected-game-executable";

    /// <summary>The app part of the bound id made for a user-chosen game: <c>gpu-selected-&lt;12 hex&gt;</c>. No table application may use this id.</summary>
    public const string SelectedGameApp = "selected";

    public static bool IsSelectedGamePlaceholder(string? id) => string.Equals(id, SelectedGamePlaceholder, StringComparison.Ordinal);

    public static bool IsSelectedGameTarget(string? id) => IsBoundGpuTarget(id) && id!.StartsWith("gpu-" + SelectedGameApp + "-", StringComparison.Ordinal);

    /// <summary>True for the placeholder or any spelling that normalizes to it ("Discovered_Run.Entry"), so look-alikes cannot slip into another entry.</summary>
    public static bool IsPlaceholderLike(string? id) => SecurityDenyList.Normalize(id) is "discoveredrunentry" or "selectedgameexecutable";

    /// <summary>True only for the exact placeholder spelling.</summary>
    public static bool IsPlaceholder(string? id) => string.Equals(id, DiscoveredRunPlaceholder, StringComparison.Ordinal);

    /// <summary>True for a strict engine-bound Run token: scope prefix, lowercase slug, 12 hex digits (see <see cref="StartupTargetToken.For"/>).</summary>
    public static bool IsBoundRunToken(string? id) => id is not null && TokenShape().IsMatch(id) && StartupTargetToken.ScopeOf(id) is not null;

    /// <summary>
    /// True for the id the engine's binder makes from a token ('.' replaced by '-'): scope prefix, slug, 12 hex digits. Only the engine may produce
    /// such a target for one bound entry at plan time; a catalog entry that names one is rejected by lint (see <see cref="CatalogLinter.Lint"/>).
    /// </summary>
    public static bool IsBoundTargetId(string? id) => id is { Length: > 0 and <= EngineTargetId.MaxLength } && BoundTargetShape().IsMatch(id);

    /// <summary>
    /// True for the id the engine binds a per-app GPU target to: its table app id plus 12 hex digits of the executable path's SHA-256. Like a bound
    /// startup id it is made only by the engine, so a catalog entry naming one is rejected.
    /// </summary>
    public static bool IsBoundGpuTarget(string? id) => id is not null && BoundGpuShape().IsMatch(id);

    [GeneratedRegex(@"^gpu-[a-z0-9_]{1,40}-[0-9a-f]{12}\z", RegexOptions.CultureInvariant)]
    private static partial Regex BoundGpuShape();

    // \z, never $. Slug is at most 60 characters of [a-z0-9_-], hash is the first 12 hex digits of a SHA-256.
    [GeneratedRegex(@"^(hkcu|hklm|hklm32)\.[a-z0-9_-]{1,60}\.[0-9a-f]{12}\z", RegexOptions.CultureInvariant)]
    private static partial Regex TokenShape();

    [GeneratedRegex(@"^(hkcu|hklm|hklm32)-[a-z0-9_-]{1,60}-[0-9a-f]{12}\z", RegexOptions.CultureInvariant)]
    private static partial Regex BoundTargetShape();
}
