namespace Revifox.Core;

/// <summary>
/// Observed candidate process for on-demand capture, bound by PID + creation timestamp + hashed executable path
/// to prevent PID reuse or capturing a launcher/overlay instead of the actual rendering game process.
/// </summary>
public sealed record GameProcessCandidate(
    int ProcessId,
    DateTimeOffset ProcessCreationTimeUtc,
    string ExecutableName,
    string ExecutablePathFingerprint,
    bool HasRenderingSwapChain,
    string? AdapterLuid = null);

/// <summary>Explicit user consent bound to one exact game process lifetime.</summary>
public sealed record GameCaptureConsentRecord(
    bool Granted,
    int ProcessId,
    DateTimeOffset ProcessCreationTimeUtc,
    string ExecutablePathFingerprint,
    DateTimeOffset GrantedAtUtc);

/// <summary>Measured overhead of an on-demand PresentMon capture run.</summary>
public sealed record CaptureOverheadMetrics(
    double WallDurationMs,
    double RunnerCpuTimeMs,
    int ParsedFrameRows);

public sealed record GameCaptureBindingValidation(
    bool Allowed,
    string Reason);

/// <summary>
/// game process identity &amp; launcher/overlay exclusion classifier.
/// Separates game launchers and overlays from rendering game processes and binds capture consent
/// to exact (PID, ProcessCreationTimeUtc, ExecutablePathFingerprint) to defeat PID reuse.
/// </summary>
public static class GameProcessClassifier
{
    private static readonly HashSet<string> LauncherAndOverlayExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "steam.exe",
        "steamwebhelper.exe",
        "epicgameslauncher.exe",
        "eadesktop.exe",
        "eabackgroundservice.exe",
        "upc.exe",
        "ubisoftconnect.exe",
        "battle.net.exe",
        "riotclientservices.exe",
        "riotclientux.exe",
        "galaxyclient.exe",
        "xboxpcapp.exe",
        "gamebar.exe",
        "gamebarftserver.exe",
        "discord.exe",
        "overwolf.exe",
        "rtss.exe",
        "nvcontainer.exe",
        "radeonsoftware.exe",
    };

    public static bool IsLauncherOrOverlay(string? executableName) =>
        !string.IsNullOrWhiteSpace(executableName)
        && LauncherAndOverlayExecutables.Contains(executableName.Trim());

    public static GameCaptureBindingValidation ValidateTargetAndConsent(
        GameProcessCandidate target,
        GameCaptureConsentRecord? consent)
    {
        ArgumentNullException.ThrowIfNull(target);

        if (target.ProcessId <= 0 || string.IsNullOrWhiteSpace(target.ExecutableName) || string.IsNullOrWhiteSpace(target.ExecutablePathFingerprint))
            return new(false, "Target game process identity is incomplete.");

        if (IsLauncherOrOverlay(target.ExecutableName))
            return new(false, $"Excluded: '{target.ExecutableName}' is a launcher or overlay, not the rendering game process.");

        if (!target.HasRenderingSwapChain)
            return new(false, $"Target '{target.ExecutableName}' has no active rendering swap-chain.");

        if (consent is null || !consent.Granted)
            return new(false, "Explicit capture consent is required before starting on-demand PresentMon capture.");

        if (consent.ProcessId != target.ProcessId
            || consent.ProcessCreationTimeUtc != target.ProcessCreationTimeUtc
            || !string.Equals(consent.ExecutablePathFingerprint, target.ExecutablePathFingerprint, StringComparison.Ordinal))
        {
            return new(false, "Process identity mismatch or PID reuse detected between capture consent and target process.");
        }

        return new(true, "Target process identity, swap-chain presence, and capture consent verified.");
    }
}
