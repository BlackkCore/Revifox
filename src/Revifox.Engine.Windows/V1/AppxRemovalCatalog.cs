namespace Revifox.Engine.Windows.V1;

public enum AppxRemovalCategory
{
    MicrosoftApps,
    MicrosoftEcosystem,
    UtilitiesProductivity,
    BingWebServices,
    DeveloperTools,
    XboxGaming,
}

public sealed record AppxRemovalEntry(
    string Id,
    string DisplayName,
    AppxRemovalCategory Category,
    string PackageNamePattern,
    string? InstallSourceId,
    string? InstallSourceName,
    string Description,
    string? DependencyWarning = null,
    string? StoreProductId = null)
{
    public string? EffectiveStoreProductId =>
        !string.IsNullOrWhiteSpace(StoreProductId)
            ? StoreProductId
            : string.Equals(InstallSourceName, "msstore", StringComparison.OrdinalIgnoreCase)
                ? InstallSourceId
                : null;

    public string? StoreUri => AppxRemovalEngine.BuildStoreUri(EffectiveStoreProductId);
    public bool HasWinGetSource => !string.IsNullOrWhiteSpace(InstallSourceId) && !string.IsNullOrWhiteSpace(InstallSourceName);
    public bool HasStoreListing => !string.IsNullOrWhiteSpace(StoreUri);
    public bool HasInstallSource => HasWinGetSource || HasStoreListing;
}

public enum AppxOperationOutcome
{
    Installed,
    Removed,
    StoreFallbackAvailable,
    OpenedInStore,
    Unavailable,
    Failed,
}

public sealed record AppxPackageState(
    AppxRemovalEntry Entry,
    bool IsInstalledForUser,
    bool IsProvisioned,
    string? PackageFullName,
    string? InstallLocation)
{
    public bool IsPresent => IsInstalledForUser || IsProvisioned;
}

public sealed record AppxOperationResult(
    string EntryId,
    string DisplayName,
    bool Succeeded,
    string Message,
    AppxOperationOutcome Outcome = AppxOperationOutcome.Failed,
    string? StoreUri = null,
    string? TechnicalDetail = null);

/// <summary>
/// Approved Revifox AppX Removal catalog covering 34 built-in Windows 11 apps across 6 categories.
/// Protects essential Windows components (Store, App Installer, Security, VCLibs, Gaming Services)
/// and never claims removing built-in apps automatically increases gaming FPS.
/// </summary>
public static class AppxRemovalCatalog
{
    private static readonly string[] ProtectedPrefixes =
    [
        "Microsoft.WindowsStore",
        "Microsoft.DesktopAppInstaller",
        "Microsoft.SecHealthUI",
        "Microsoft.VCLibs",
        "Microsoft.UI.Xaml",
        "Microsoft.NET.",
        "Microsoft.WindowsAppRuntime",
        "Microsoft.GamingServices",
        "MicrosoftWindows.Client",
        "Microsoft.AAD.BrokerPlugin",
        "Microsoft.AccountsControl",
        "Microsoft.Windows.ShellExperienceHost",
        "Microsoft.Windows.StartMenuExperienceHost",
    ];

    public static bool IsProtectedPackage(string packageName) =>
        ProtectedPrefixes.Any(p => packageName.StartsWith(p, StringComparison.OrdinalIgnoreCase));

    public static IReadOnlyList<AppxRemovalEntry> All { get; } =
    [
        // 1. Microsoft Apps (5)
        new("appx.feedbackhub", "Feedback Hub", AppxRemovalCategory.MicrosoftApps, "Microsoft.WindowsFeedbackHub",
            "9NBLGGH4R32N", "msstore", "Microsoft diagnostic feedback reporting app. Removal frees app clutter; does not increase FPS."),
        new("appx.gethelp", "Get Help", AppxRemovalCategory.MicrosoftApps, "Microsoft.GetHelp",
            "9PKDZBMV1H3T", "msstore", "Microsoft support & troubleshooting assistant app."),
        new("appx.microsoft365", "Microsoft 365", AppxRemovalCategory.MicrosoftApps, "Microsoft.MicrosoftOfficeHub",
            "9WZDNCRD29V9", "msstore", "Microsoft 365 (Office) launcher hub. Does not remove desktop Office installations."),
        new("appx.teams", "Teams", AppxRemovalCategory.MicrosoftApps, "MSTeams",
            "Microsoft.Teams", "winget", "Microsoft Teams chat and meetings app.", StoreProductId: "XP8BT8DW290MPQ"),
        new("appx.outlook", "Outlook", AppxRemovalCategory.MicrosoftApps, "Microsoft.OutlookForWindows",
            "9NRX63209R7B", "msstore", "New Outlook for Windows mail and calendar client."),

        // 2. Microsoft Ecosystem (2)
        new("appx.mobiledevices", "Mobile Devices", AppxRemovalCategory.MicrosoftEcosystem, "MicrosoftWindows.CrossDevice",
            null, null, "Cross-device phone integration background experience. No standalone Store reinstall source."),
        new("appx.phonelink", "Phone Link", AppxRemovalCategory.MicrosoftEcosystem, "Microsoft.YourPhone",
            "9NMPJ99VJBWV", "msstore", "Connects Android/iOS phones for notifications, messages, and calls."),

        // 3. Utilities & Productivity (14)
        new("appx.calculator", "Calculator", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.WindowsCalculator",
            "9WZDNCRFHVN5", "msstore", "Built-in Windows Calculator app."),
        new("appx.camera", "Camera", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.WindowsCamera",
            "9WZDNCRFJBBG", "msstore", "Built-in Windows webcam and photo capture app."),
        new("appx.clipchamp", "Clipchamp", AppxRemovalCategory.UtilitiesProductivity, "Clipchamp.Clipchamp",
            "9P1J8S7CCWWT", "msstore", "Preinstalled Microsoft Clipchamp video editor."),
        new("appx.clock", "Clock", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.WindowsAlarms",
            "9WZDNCRFJ3PR", "msstore", "Windows Clock, alarms, timers, and Focus Sessions app."),
        new("appx.mediaplayer", "Media Player", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.ZuneMusic",
            "9WZDNCRFJ3PT", "msstore", "Built-in Windows Media Player for audio and video playback."),
        new("appx.moviestv", "Movies & TV", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.ZuneVideo",
            "9WZDNCRFJ3P2", "msstore", "Legacy Microsoft Movies & TV video player app."),
        new("appx.notepad", "Notepad", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.WindowsNotepad",
            "9MSMLRH6LZF3", "msstore", "Modern tabbed Windows Notepad text editor."),
        new("appx.paint", "Paint", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.Paint",
            "9PCFS5B6T72H", "msstore", "Built-in Windows Paint image editor."),
        new("appx.photos", "Photos", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.Windows.Photos",
            "9WZDNCRFJBH4", "msstore", "Built-in Windows Photos viewer and gallery."),
        new("appx.quickassist", "Quick Assist", AppxRemovalCategory.UtilitiesProductivity, "MicrosoftCorporationII.QuickAssist",
            "9P7BP5VNWKX5", "msstore", "Microsoft remote assistance screen-sharing utility."),
        new("appx.snippingtool", "Snipping Tool", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.ScreenSketch",
            "9MZ95KL8MR0L", "msstore", "Built-in Windows screenshot and screen recording tool."),
        new("appx.soundrecorder", "Sound Recorder", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.WindowsSoundRecorder",
            "9WZDNCRFHWKN", "msstore", "Built-in Windows microphone audio recorder."),
        new("appx.stickynotes", "Sticky Notes", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.MicrosoftStickyNotes",
            "9NBLGGH4QGHW", "msstore", "Desktop Sticky Notes app."),
        new("appx.todo", "To Do", AppxRemovalCategory.UtilitiesProductivity, "Microsoft.Todos",
            "9NBLGGH5R558", "msstore", "Microsoft To Do task manager app."),

        // 4. Bing & Web Services (5)
        new("appx.bingsearch", "Bing Search", AppxRemovalCategory.BingWebServices, "Microsoft.BingSearch",
            "9NZBF4GT040C", "msstore", "Windows web search Bing provider package."),
        new("appx.copilot", "Copilot", AppxRemovalCategory.BingWebServices, "Microsoft.Copilot",
            "9NHT9RB2F4HD", "msstore", "Microsoft Copilot AI companion app."),
        new("appx.news", "News", AppxRemovalCategory.BingWebServices, "Microsoft.BingNews",
            "9WZDNCRFHVFW", "msstore", "Microsoft News feed app."),
        new("appx.startexperiences", "Start Experiences App", AppxRemovalCategory.BingWebServices, "Microsoft.StartExperiencesApp",
            "9PC1H9VN18CM", "msstore", "Start Menu web cards and feed experiences package."),
        new("appx.weather", "Weather", AppxRemovalCategory.BingWebServices, "Microsoft.BingWeather",
            "9WZDNCRFJ3Q2", "msstore", "Microsoft Weather forecast app."),

        // 5. Developer Tools (2)
        new("appx.devhome", "Dev Home", AppxRemovalCategory.DeveloperTools, "Microsoft.Windows.DevHome",
            null, null, "Retired Microsoft Dev Home developer dashboard. Reinstallation unavailable via WinGet or Microsoft Store."),
        new("appx.powerautomate", "Power Automate", AppxRemovalCategory.DeveloperTools, "Microsoft.PowerAutomateDesktop",
            "9NFTCH6J7FHV", "msstore", "Microsoft Power Automate Desktop workflow automation app."),

        // 6. Xbox & Gaming (6)
        new("appx.solitaire", "Solitaire Collection", AppxRemovalCategory.XboxGaming, "Microsoft.MicrosoftSolitaireCollection",
            "9WZDNCRFHWD2", "msstore", "Preinstalled Microsoft Solitaire Collection game."),
        new("appx.xboxapp", "Xbox App", AppxRemovalCategory.XboxGaming, "Microsoft.GamingApp",
            "9MV0B5HZVK9Z", "msstore", "Xbox PC and Game Pass launcher app.",
            "Keep installed if you use PC Game Pass or Microsoft Store games."),
        new("appx.xboxgamebar", "Xbox Game Bar", AppxRemovalCategory.XboxGaming, "Microsoft.XboxGamingOverlay",
            "9NZKPSTSNW4P", "msstore", "Xbox Game Bar overlay (Win+G).",
            "Some Xbox/Store games and dual-CCD AMD CPUs use Game Bar for game detection."),
        new("appx.xboxidentity", "Xbox Identity Provider", AppxRemovalCategory.XboxGaming, "Microsoft.XboxIdentityProvider",
            "9WZDNCRD1HKW", "msstore", "Xbox Live account sign-in provider.",
            "Required for signing into Xbox, Game Pass, Minecraft, and Microsoft Store games."),
        new("appx.xboxspeech", "Xbox Speech To Text Overlay", AppxRemovalCategory.XboxGaming, "Microsoft.XboxSpeechToTextOverlay",
            null, null, "Xbox accessibility speech-to-text overlay. No standalone Store reinstall source."),
        new("appx.xboxtcui", "Xbox TCUI", AppxRemovalCategory.XboxGaming, "Microsoft.Xbox.TCUI",
            null, null, "Xbox Live in-game UI helper component. No standalone Store reinstall source.",
            "Keep installed if you play Xbox or Microsoft Store games."),
    ];
}

/// <summary>
/// Detects actual per-user &amp; provisioned AppX packages, removes selected packages cleanly,
/// and supports reinstalling packages ONLY when a valid WinGet/Store source exists.
/// </summary>
public sealed class AppxRemovalEngine(
    INativeWindowsBackend backend,
    RevifoxJournalStore journal,
    Func<IReadOnlyList<string>, (int ExitCode, string StdOut, string StdErr)>? runInteractiveWinGet = null)
{
    public IReadOnlyList<AppxPackageState> DetectAll()
    {
        var userPackages = new Dictionary<string, (string FullName, string Location)>(StringComparer.OrdinalIgnoreCase);
        var provisionedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (backend is LiveWindowsBackend)
        {
            const string script =
                "$ErrorActionPreference='SilentlyContinue'; " +
                "Get-AppxPackage -AllUsers | ForEach-Object { Write-Output \"USER|$($_.Name)|$($_.PackageFullName)|$($_.InstallLocation)\" }; " +
                "Get-AppxProvisionedPackage -Online | ForEach-Object { Write-Output \"PROV|$($_.DisplayName)\" }";
            var (exit, stdout, _) = backend.RunSystemTool("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], TimeSpan.FromSeconds(25));
            if (exit == 0 && !string.IsNullOrWhiteSpace(stdout))
            {
                foreach (var line in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    if (line.StartsWith("USER|", StringComparison.Ordinal))
                    {
                        var parts = line.Split('|', 4);
                        if (parts.Length >= 4 && !string.IsNullOrWhiteSpace(parts[1]))
                            userPackages[parts[1].Trim()] = (parts[2].Trim(), parts[3].Trim());
                    }
                    else if (line.StartsWith("PROV|", StringComparison.Ordinal))
                    {
                        var name = line[5..].Trim();
                        if (!string.IsNullOrWhiteSpace(name))
                            provisionedNames.Add(name);
                    }
                }
            }
        }
        else
        {
            foreach (var p in backend.EnumerateAppxPackages())
                userPackages[p.Name] = (p.PackageFullName, "");
        }

        var result = new List<AppxPackageState>(AppxRemovalCatalog.All.Count);
        foreach (var entry in AppxRemovalCatalog.All)
        {
            var hasUser = userPackages.TryGetValue(entry.PackageNamePattern, out var info);
            var hasProv = provisionedNames.Contains(entry.PackageNamePattern);
            result.Add(new AppxPackageState(
                entry,
                hasUser,
                hasProv,
                hasUser ? info.FullName : null,
                hasUser ? info.Location : null));
        }
        return result;
    }

    public AppxOperationResult RemovePackage(AppxRemovalEntry entry)
    {
        if (AppxRemovalCatalog.IsProtectedPackage(entry.PackageNamePattern))
            return new(entry.Id, entry.DisplayName, false, "Blocked: protected Windows component.");

        var ok = backend.RemoveAppxPackage(entry.PackageNamePattern);
        if (ok)
        {
            journal.RecordApply(
                entry.Id,
                $"Remove built-in app: {entry.DisplayName}",
                "AppX Removal",
                "Apps",
                entry.HasInstallSource ? ActionReversibility.PartlyReversible : ActionReversibility.NotReversible,
                ActionRecordState.NotReversible,
                null,
                null,
                entry.HasInstallSource
                    ? $"Removed {entry.PackageNamePattern} (per-user & provisioned). Can be reinstalled from {entry.InstallSourceName}."
                    : $"Removed {entry.PackageNamePattern} (per-user & provisioned). No standalone reinstall source.");
            return new(entry.Id, entry.DisplayName, true, $"Removed {entry.DisplayName}.", AppxOperationOutcome.Removed);
        }

        return new(entry.Id, entry.DisplayName, false, $"Could not remove {entry.DisplayName} (may be protected or already removed).", AppxOperationOutcome.Failed);
    }

    public const int WinGetNoApplicationsFound = Revifox.WinGet.WinGetExitCodes.NoApplicationsFound;

    public static string? BuildStoreUri(string? productId)
    {
        if (string.IsNullOrWhiteSpace(productId)) return null;
        var clean = productId.Trim();
        if (clean.Length is < 10 or > 16) return null;
        foreach (var ch in clean)
        {
            if (!char.IsAsciiLetterOrDigit(ch)) return null;
        }
        return $"ms-windows-store://pdp/?productid={clean}";
    }

    public (bool Found, bool SourceError, int ExitCode, string TechnicalDetail) CheckWinGetAvailability(AppxRemovalEntry entry)
    {
        if (!entry.HasWinGetSource || string.IsNullOrWhiteSpace(entry.InstallSourceId))
            return (false, false, WinGetNoApplicationsFound, "No WinGet package identifier configured.");

        var searchArgs = new List<string>
        {
            "search", "--id", entry.InstallSourceId, "--exact",
            "--accept-source-agreements",
        };
        if (!string.IsNullOrWhiteSpace(entry.InstallSourceName))
        {
            searchArgs.Add("--source");
            searchArgs.Add(entry.InstallSourceName);
        }

        var (exit, stdout, stderr) = RunWinGet(searchArgs, TimeSpan.FromSeconds(45));
        var detail = BuildTechnicalDetail(exit, stdout, stderr);

        if (exit == 0 && !string.IsNullOrWhiteSpace(stdout)
            && stdout.Contains(entry.InstallSourceId, StringComparison.OrdinalIgnoreCase)
            && !stdout.Contains("No package found", StringComparison.OrdinalIgnoreCase))
        {
            return (true, false, 0, detail);
        }

        var notFound = exit == WinGetNoApplicationsFound
            || stdout.Contains("No package found", StringComparison.OrdinalIgnoreCase)
            || stderr.Contains("No package found", StringComparison.OrdinalIgnoreCase);

        return (false, !notFound, exit, detail);
    }

    public AppxOperationResult InstallPackage(AppxRemovalEntry entry)
    {
        var storeUri = entry.StoreUri;
        if (!entry.HasWinGetSource && !entry.HasStoreListing)
        {
            return new(
                entry.Id,
                entry.DisplayName,
                false,
                "Reinstallation Unavailable",
                AppxOperationOutcome.Unavailable);
        }

        if (!entry.HasWinGetSource && storeUri is not null)
        {
            return new(
                entry.Id,
                entry.DisplayName,
                false,
                $"Not available via WinGet. Open the official Microsoft Store listing to install {entry.DisplayName} manually.",
                AppxOperationOutcome.StoreFallbackAvailable,
                StoreUri: storeUri);
        }

        // Pre-check availability via WinGet before attempting installation so missing Store packages
        // (such as Solitaire Collection 9WZDNCRFHWD2 -> 0x8A150014) fall back cleanly to official Store URI.
        var availability = CheckWinGetAvailability(entry);
        if (!availability.Found)
        {
            if (storeUri is not null)
            {
                var reason = availability.SourceError
                    ? $"WinGet could not query '{entry.InstallSourceName}' for {entry.DisplayName}. Open the official Microsoft Store listing to install manually. ({availability.TechnicalDetail})"
                    : $"{entry.DisplayName} is not discoverable through WinGet ({entry.InstallSourceName}). Open the official Microsoft Store listing to install manually. ({availability.TechnicalDetail})";
                return new(
                    entry.Id,
                    entry.DisplayName,
                    false,
                    reason,
                    AppxOperationOutcome.StoreFallbackAvailable,
                    StoreUri: storeUri,
                    TechnicalDetail: availability.TechnicalDetail);
            }

            if (!availability.SourceError)
            {
                return new(
                    entry.Id,
                    entry.DisplayName,
                    false,
                    $"Reinstallation Unavailable ({availability.TechnicalDetail})",
                    AppxOperationOutcome.Unavailable,
                    TechnicalDetail: availability.TechnicalDetail);
            }

            return new(
                entry.Id,
                entry.DisplayName,
                false,
                ExplainWinGetFailure(entry.DisplayName, availability.ExitCode, availability.TechnicalDetail, hasStoreFallback: false),
                AppxOperationOutcome.Failed,
                TechnicalDetail: availability.TechnicalDetail);
        }

        var args = new List<string>
        {
            "install", "--id", entry.InstallSourceId!, "--exact", "--silent",
            "--accept-package-agreements", "--accept-source-agreements",
        };
        if (!string.IsNullOrWhiteSpace(entry.InstallSourceName))
        {
            args.Add("--source");
            args.Add(entry.InstallSourceName);
        }

        var (exit, stdout, stderr) = RunWinGet(args, TimeSpan.FromMinutes(3));
        var kind = Revifox.WinGet.WinGetExitCodes.Classify(exit);
        if (kind is Revifox.WinGet.WinGetResultKind.Succeeded)
            return new(entry.Id, entry.DisplayName, true, $"Installed {entry.DisplayName} via {entry.InstallSourceName}.", AppxOperationOutcome.Installed);
        if (kind is Revifox.WinGet.WinGetResultKind.RestartRequired)
            return new(entry.Id, entry.DisplayName, true, $"Installed {entry.DisplayName} via {entry.InstallSourceName}. Restart Windows to finish.", AppxOperationOutcome.Installed);
        if (kind is Revifox.WinGet.WinGetResultKind.AlreadyInstalled)
            return new(entry.Id, entry.DisplayName, true, $"{entry.DisplayName} is already installed.", AppxOperationOutcome.Installed);

        var technical = BuildTechnicalDetail(exit, stdout, stderr);

        if (exit == WinGetNoApplicationsFound && storeUri is not null)
        {
            return new(
                entry.Id,
                entry.DisplayName,
                false,
                $"{entry.DisplayName} could not be found in WinGet ({entry.InstallSourceName}). Open the official Microsoft Store listing to install manually. ({technical})",
                AppxOperationOutcome.StoreFallbackAvailable,
                StoreUri: storeUri,
                TechnicalDetail: technical);
        }

        return new(
            entry.Id,
            entry.DisplayName,
            false,
            ExplainWinGetFailure(entry.DisplayName, exit, technical, hasStoreFallback: storeUri is not null),
            AppxOperationOutcome.Failed,
            StoreUri: storeUri,
            TechnicalDetail: technical);
    }

    private (int ExitCode, string StdOut, string StdErr) RunWinGet(IReadOnlyList<string> args, TimeSpan timeout) =>
        runInteractiveWinGet is not null
            ? runInteractiveWinGet(args)
            : backend.RunSystemTool("winget.exe", args, timeout);

    public static string BuildTechnicalDetail(int exitCode, string stdout, string stderr)
    {
        var hex = $"0x{unchecked((uint)exitCode):X8}";
        var raw = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
        var cleanLines = (raw ?? "")
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .Where(l => l.Length > 1 && l is not ("-" or "\\" or "|" or "/"))
            .Take(2);
        var snippet = string.Join(" ", cleanLines);
        if (snippet.Length > 140) snippet = snippet[..140] + "…";
        return string.IsNullOrWhiteSpace(snippet)
            ? $"exit {exitCode} / {hex}"
            : $"exit {exitCode} / {hex}: {snippet}";
    }

    public static string ExplainWinGetFailure(string displayName, int exitCode, string technicalDetail, bool hasStoreFallback)
    {
        var summary = exitCode switch
        {
            Revifox.WinGet.WinGetExitCodes.NoApplicationsFound => $"{displayName} was not found in the configured WinGet source.",
            Revifox.WinGet.WinGetExitCodes.NoApplicableInstaller => $"No compatible installer for {displayName} matched this version of Windows.",
            Revifox.WinGet.WinGetExitCodes.InstallerHashMismatch => $"Installer integrity verification failed for {displayName}.",
            Revifox.WinGet.WinGetExitCodes.NoSourcesDefined => $"No WinGet source is configured, so {displayName} cannot be looked up.",
            unchecked((int)0x8A15000B) => $"The WinGet source data is damaged (use Repair WinGet) and {displayName} cannot be installed.",
            unchecked((int)0x8A150008) => $"Download failed for {displayName}. Check internet connectivity or Microsoft Store access.",
            Revifox.WinGet.WinGetExitCodes.InstallNoNetwork => $"{displayName} needs an internet connection to install.",
            unchecked((int)0x8A15002A) => $"The package manifest for {displayName} is invalid.",
            -1 => $"WinGet is unavailable or timed out while processing {displayName}.",
            _ => $"WinGet could not install {displayName}.",
        };
        var suffix = hasStoreFallback ? " You can open the official Microsoft Store listing to install it manually." : "";
        return $"{summary}{suffix} ({technicalDetail})";
    }
}
