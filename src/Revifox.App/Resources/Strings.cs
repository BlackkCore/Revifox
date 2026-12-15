using System.Resources;
using Revifox.Core;

namespace Revifox.App.Resources;

/// <summary>Typed access to Strings.resx (English now; other languages are added as satellite resx files).</summary>
public static class Strings
{
    private static readonly ResourceManager Manager = new("Revifox.App.Resources.Strings", typeof(Strings).Assembly);

    /// <summary>String by resource name for the current UI culture; a missing name throws (a test checks every key used in XAML and code exists in every language).</summary>
    public static string Get(string name) =>
        Manager.GetString(name) ?? throw new InvalidOperationException($"Missing string resource '{name}'.");

    /// <summary>Engine wording (see <see cref="RuntimeText"/>): the translation under "Rt.&lt;key&gt;" for the current UI culture, or null to keep the English default.</summary>
    public static string? TryGetRuntime(string key) => Manager.GetString("Rt." + key);

    public static string Format(string name, params object?[] args) =>
        string.Format(System.Globalization.CultureInfo.CurrentUICulture, Get(name), args);

    public static string WindowTitle => Get(nameof(WindowTitle));
    public static string Heading => Get(nameof(Heading));
    public static string NoWatcherRunYet => Get(nameof(NoWatcherRunYet));
    public static string NeedsAdminRun => Get(nameof(NeedsAdminRun));
    public static string NotEnoughData => Get(nameof(NotEnoughData));
    public static string DatabaseError => Get(nameof(DatabaseError));
    public static string MedianLabel => Get(nameof(MedianLabel));
    public static string MedianPreliminaryLabel => Get(nameof(MedianPreliminaryLabel));
    public static string SecondsFormat => Get(nameof(SecondsFormat));
    public static string ChartName => Get(nameof(ChartName));
    public static string ChartSummaryOne => Get(nameof(ChartSummaryOne));
    public static string ChartSummaryMany => Get(nameof(ChartSummaryMany));
    public static string LogUnavailable => Get(nameof(LogUnavailable));
    public static string BannerPrefix => Get(nameof(BannerPrefix));
    public static string BannerBootLogDenied => Get(nameof(BannerBootLogDenied));
    public static string BannerBootLogUnavailable => Get(nameof(BannerBootLogUnavailable));
    public static string BannerInterrupted => Get(nameof(BannerInterrupted));
    public static string EventsHeading => Get(nameof(EventsHeading));
    public static string EventsListName => Get(nameof(EventsListName));
    public static string EventsFootnote => Get(nameof(EventsFootnote));

    public static string KindBoot => Get(nameof(KindBoot));
    public static string BootDurationUnknown => Get(nameof(BootDurationUnknown));
    public static string BootNotComparable => Get(nameof(BootNotComparable));
    public static string StepSlower => Get(nameof(StepSlower));
    public static string StepFaster => Get(nameof(StepFaster));
    public static string StepTitle => Get(nameof(StepTitle));
    public static string CauseConfirmed => Get(nameof(CauseConfirmed));
    public static string CauseSuspected => Get(nameof(CauseSuspected));
    public static string CauseSuspectedMore => Get(nameof(CauseSuspectedMore));
    public static string CauseUnknown => Get(nameof(CauseUnknown));
    public static string CauseRelated => Get(nameof(CauseRelated));
    public static string CauseFootnote => Get(nameof(CauseFootnote));
    public static string FindingTitle => Get(nameof(FindingTitle));

    /// <summary>Text label of a finding kind (never colour alone). A kind without a resource throws, which the enumerating test catches.</summary>
    public static string FindingKindLabel(FindingKind kind) => Get("Finding" + kind);

    public static string SeverityLabel(FindingSeverity severity) => Get("Severity" + severity);

    public static string BasisLabel(EvidenceBasis basis) => Get("Basis" + basis);

    /// <summary>Text label of an event kind (never colour alone). A kind without a resource throws, which the kind-enumerating test catches.</summary>
    public static string KindLabel(TimelineEventKind kind) => Get("Kind" + kind);
}
