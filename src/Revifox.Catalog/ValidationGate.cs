using Revifox.Core;

namespace Revifox.Catalog;

/// <summary>What the user must accept before a fix may be applied on this PC; the default value means nothing.</summary>
public readonly record struct ApplyWarning(bool Untested, bool OutOfSupport)
{
    public const string UntestedText = "Not tested on your Windows version or edition";
    public const string OutOfSupportText = "Microsoft no longer supports this version of Windows";
    public bool Needed => Untested || OutOfSupport;
    public override string ToString() => string.Join(". ", new[] { Untested ? UntestedText : null, OutOfSupport ? OutOfSupportText : null }.Where(t => t is not null));
}

/// <summary>
/// The pure per-PC gate facts, in one place so the engine's <c>ExecutionGate</c> and the app's read-only "available on this PC" labels cannot drift apart:
/// validation status for THIS feature version and edition, the servicing check, the compatibility range, and the edition/architecture mapping.
/// Nothing here reads or changes the PC.
/// </summary>
public static class ValidationGate
{
    public const ValidationStatus MinimumStatus = ValidationStatus.DevPcValidated;

    /// <summary>
    /// A fully reversible fix may be applied on any Windows 11 x64 desktop edition without a test record for that version or edition; the entry's tested
    /// version and edition lists and the servicing dates then only decide the <see cref="ApplyWarning"/>. A fix that cannot be fully undone, or one whose
    /// original is not stored exactly, keeps the strict path (record, tested range, servicing). The caller still has to rule out managed PCs.
    /// </summary>
    public static bool OpenByAcceptance(CatalogEntry entry, string featureVersion, WindowsEdition? edition, CpuArchitecture? architecture, bool otherClientEdition = false) =>
        entry.Reversibility == Reversibility.Reversible
        && architecture == CpuArchitecture.X64 && (entry.Compatibility?.Architectures ?? []).Contains(CpuArchitecture.X64)
        && featureVersion?.StartsWith("11-", StringComparison.Ordinal) == true
        && (edition is { } ed ? Enum.IsDefined(ed) : otherClientEdition)
        // shortcut: startup originals are kept as on/off, not the raw StartupApproved bytes; open them once those bytes are journalled and restored.
        && !(entry.Apply ?? []).Any(o => o is DisableStartupEntry)
        // shortcut: the typed v2 operations have no live Windows acceptance yet; they need a test record until they do.
        && !(entry.Apply ?? []).Any(o => o is SetNetworkDns or SetWindowsOptionalFeature or SetPerAppGpuPreference)
        && HardwareProblem(entry) is null;

    /// <summary>
    /// Why a fix may only be previewed, whatever its record says and whatever the user accepts: it needs hardware support this app cannot check.
    /// Keyed on the setting, not the entry id. Null otherwise.
    /// </summary>
    // shortcut: there is no GPU or driver capability check, so this setting is never changed; remove once Revifox can verify both.
    public static string? HardwareProblem(CatalogEntry entry) =>
        (entry.Apply ?? []).Any(o => o is SetRegistryValue { Setting.Value: "graphics.hardware-gpu-scheduling" })
            ? "preview only: Revifox cannot yet check that your graphics card and driver support this" : null;

    /// <summary>The warning for an entry that is <see cref="OpenByAcceptance"/>.</summary>
    public static ApplyWarning WarningFor(CatalogEntry entry, string featureVersion, WindowsEdition? edition, DateTimeOffset now)
    {
        var tested = StatusFor(entry, featureVersion, edition) >= MinimumStatus
            && CompatibilityProblem(entry, featureVersion, edition, CpuArchitecture.X64) is null;
        // Only claimed when the dates are known; an edition without a track of its own counts only once both tracks have ended.
        ServicingChannel[] channels = edition switch
        {
            WindowsEdition.Home or WindowsEdition.Pro => [ServicingChannel.HomePro],
            WindowsEdition.Enterprise or WindowsEdition.Education => [ServicingChannel.EnterpriseEducation],
            _ => [ServicingChannel.HomePro, ServicingChannel.EnterpriseEducation],
        };
        var ended = WindowsServicing.IsKnown(featureVersion) && !channels.Any(c => WindowsServicing.IsServiced(featureVersion, c, now));
        return new ApplyWarning(!tested, ended);
    }

    /// <summary>Maps the registry EditionID to the catalog's edition; anything else (LTSC, IoT, multi-session, Workstation) is null = unknown, so diagnosis-only.</summary>
    public static WindowsEdition? EditionOf(string? editionId) => editionId switch
    {
        "Core" or "CoreN" or "CoreSingleLanguage" or "CoreCountrySpecific" => WindowsEdition.Home,
        "Professional" or "ProfessionalN" => WindowsEdition.Pro,
        "Enterprise" or "EnterpriseN" => WindowsEdition.Enterprise,
        "Education" or "EducationN" => WindowsEdition.Education,
        _ => null,
    };

    /// <summary>A desktop edition <see cref="EditionOf"/> has no value for. Server is not Windows 11; an unreadable edition fails closed.</summary>
    public static bool IsOtherClientEdition(string? editionId) =>
        !string.IsNullOrWhiteSpace(editionId) && EditionOf(editionId) is null && !editionId.StartsWith("Server", StringComparison.OrdinalIgnoreCase);

    public static CpuArchitecture? ArchitectureOf(string? architecture) => architecture?.ToUpperInvariant() switch
    {
        "X64" => CpuArchitecture.X64,
        "ARM64" => CpuArchitecture.Arm64,
        "X86" => CpuArchitecture.X86,
        _ => null,
    };

    /// <summary>
    /// No validation record for the feature version means <see cref="ValidationStatus.Draft"/>. A DevPcValidated-or-better record counts only for a PC
    /// whose <paramref name="edition"/> it lists; otherwise it reads as at most <see cref="ValidationStatus.FakeTested"/> (an unknown edition matches nothing).
    /// </summary>
    public static ValidationStatus StatusFor(CatalogEntry entry, string featureVersion, WindowsEdition? edition)
    {
        var record = (entry.Validation ?? []).FirstOrDefault(v => v is not null && v.FeatureVersion == featureVersion);
        if (record is null) return ValidationStatus.Draft;
        if (record.Status < MinimumStatus) return record.Status;
        return edition is { } ed && Enum.IsDefined(ed) && (record.Editions ?? []).Contains(ed) ? record.Status : ValidationStatus.FakeTested;
    }

    /// <summary>Null when Microsoft still services this version for the edition on <paramref name="now"/>; otherwise the plain diagnosis-only reason. Unknown edition or version fails closed.</summary>
    public static string? ServicingProblem(string featureVersion, WindowsEdition? edition, DateTimeOffset now)
    {
        if (edition is not { } e || !Enum.IsDefined(e))
            return "diagnosis-only: this PC's Windows edition is unknown, so it cannot be confirmed that Microsoft still updates it";
        var channel = e is WindowsEdition.Enterprise or WindowsEdition.Education ? ServicingChannel.EnterpriseEducation : ServicingChannel.HomePro;
        if (!WindowsServicing.IsKnown(featureVersion))
            return $"diagnosis-only: Windows {featureVersion} is not a version this app knows Microsoft's update support for";
        return WindowsServicing.IsServiced(featureVersion, channel, now) ? null
            : $"diagnosis-only: this Windows version is no longer updated by Microsoft ({featureVersion}, {e})";
    }

    /// <summary>Feature version, edition AND architecture must all be inside the entry's tested range. Returns the reason or null.</summary>
    public static string? CompatibilityProblem(CatalogEntry entry, string featureVersion, WindowsEdition? edition, CpuArchitecture? architecture)
    {
        var c = entry.Compatibility;
        if (!(c?.FeatureVersions ?? []).Contains(featureVersion))
            return $"outside the tested range ({featureVersion} is not a listed feature version): diagnosis-only";
        if (edition is not { } ed || !Enum.IsDefined(ed)) return "outside the tested range (this PC's Windows edition is unknown or not covered by the catalog): diagnosis-only";
        if (!(c?.Editions ?? []).Contains(ed)) return $"outside the tested range (edition {ed} is not a listed edition): diagnosis-only";
        if (architecture is not { } arch || !Enum.IsDefined(arch)) return "outside the tested range (this PC's architecture is unknown): diagnosis-only";
        if (!(c?.Architectures ?? []).Contains(arch)) return $"outside the tested range (architecture {arch} is not a listed architecture): diagnosis-only";
        return null;
    }
}
