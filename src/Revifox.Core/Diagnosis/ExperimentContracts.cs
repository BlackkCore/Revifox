using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Revifox.Core;

/// <summary>Independent state outcome dimension for an applied optimization.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<ExperimentStateStatus>))]
public enum ExperimentStateStatus
{
    Unknown,
    Applied,
    PendingReboot,
    Reverted,
    Conflict,
    Failed,
}

/// <summary>Independent stability dimension observed over the predeclared post-change stability window.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<ExperimentStabilityStatus>))]
public enum ExperimentStabilityStatus
{
    Unknown,
    PendingWindow,
    Stable,
    AdverseSignal,
}

/// <summary>Independent measured performance dimension: never collapses state or uncalibrated scores into improvement.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<ExperimentPerformanceStatus>))]
public enum ExperimentPerformanceStatus
{
    Pending,
    Improved,
    NoMeasurableChange,
    Regressed,
    Inconclusive,
}

/// <summary>Environment fingerprint binding comparable baseline and post-change observations.</summary>
public sealed record ExperimentEnvironmentV1
{
    public required int OsBuild { get; init; }
    public required string Edition { get; init; }
    public required string Architecture { get; init; }
    public required string BootType { get; init; }
    public required string PowerSource { get; init; }
    public required string UserSidHash { get; init; }
    public required bool ServicingPending { get; init; }
}

/// <summary>One valid matched observation recorded inside an <see cref="ExperimentV1"/>.</summary>
public sealed record ExperimentSampleV1
{
    public required long ObservedAtUnix { get; init; }
    public required double Value { get; init; }
    public required string Unit { get; init; }
    public string? BootOrSessionId { get; init; }
}

/// <summary>One excluded observation recorded transparently with its exclusion reason.</summary>
public sealed record ExcludedObservationV1
{
    public required long ObservedAtUnix { get; init; }
    public required string Reason { get; init; }
    public string? BootOrSessionId { get; init; }
}

/// <summary>
/// Frozen ExperimentV1 envelope.
/// Associates comparable baseline and post-change observations with a session, target, receipts and environment fingerprint.
/// </summary>
public sealed record ExperimentV1
{
    public const int CurrentSchemaVersion = 1;

    public required int SchemaVersion { get; init; }
    public required string ExperimentId { get; init; }
    public required string SessionId { get; init; }
    public required long CreatedAtUnix { get; init; }
    public required string WorkloadId { get; init; }
    public required string WorkloadVersion { get; init; }
    public required string PrimaryEndpoint { get; init; }
    public required string Unit { get; init; }
    public required ComparisonDirection Direction { get; init; }
    public required int MinSamplesPerCondition { get; init; }
    public required double PracticalEffectThreshold { get; init; }
    public required int StabilityWindowHours { get; init; }
    public required string TargetRef { get; init; }
    public required IReadOnlyList<string> ReceiptIds { get; init; }
    public required ExperimentEnvironmentV1 Environment { get; init; }
    public required IReadOnlyList<ExperimentSampleV1> BaselineSamples { get; init; }
    public required IReadOnlyList<ExperimentSampleV1> PostChangeSamples { get; init; }
    public required IReadOnlyList<ExcludedObservationV1> ExcludedObservations { get; init; }
}

/// <summary>
/// Frozen OutcomeV1 contract separating state, stability and performance dimensions independently.
/// </summary>
public sealed record OutcomeV1
{
    public const int CurrentSchemaVersion = 1;

    public required int SchemaVersion { get; init; }
    public required string ExperimentId { get; init; }
    public required ExperimentStateStatus State { get; init; }
    public required ExperimentStabilityStatus Stability { get; init; }
    public required ExperimentPerformanceStatus Performance { get; init; }
    public required int ValidBeforeCount { get; init; }
    public required int ValidAfterCount { get; init; }
    public required int ExcludedCount { get; init; }
    public double? BeforeMedian { get; init; }
    public double? AfterMedian { get; init; }
    public double? BeforeSpread { get; init; }
    public double? AfterSpread { get; init; }
    public double? Delta { get; init; }
    public required bool AttributionVerified { get; init; }
    public required IReadOnlyList<string> AdverseSignals { get; init; }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false)]
[JsonSerializable(typeof(ExperimentV1))]
[JsonSerializable(typeof(OutcomeV1))]
internal sealed partial class ExperimentJsonContext : JsonSerializerContext;

/// <summary>Strict canonical codec and validator for <see cref="ExperimentV1"/> and <see cref="OutcomeV1"/>.</summary>
public static partial class ExperimentCodec
{
    public const int MaxDocumentBytes = 256 * 1024;
    public const int MaxSamplesPerSeries = 256;
    public const int MaxReceipts = 128;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\z")]
    private static partial Regex SafeTokenRegex();

    public static byte[] Serialize(ExperimentV1 experiment)
    {
        ArgumentNullException.ThrowIfNull(experiment);
        if (!Validate(experiment, out var error))
            throw new ArgumentException("Invalid ExperimentV1: " + error, nameof(experiment));
        return JsonSerializer.SerializeToUtf8Bytes(experiment, ExperimentJsonContext.Default.ExperimentV1);
    }

    public static byte[] Serialize(OutcomeV1 outcome)
    {
        ArgumentNullException.ThrowIfNull(outcome);
        if (!Validate(outcome, out var error))
            throw new ArgumentException("Invalid OutcomeV1: " + error, nameof(outcome));
        return JsonSerializer.SerializeToUtf8Bytes(outcome, ExperimentJsonContext.Default.OutcomeV1);
    }

    public static bool TryDeserializeExperiment(byte[] bytes, out ExperimentV1? experiment, out string error)
    {
        experiment = null;
        error = "";
        if (bytes is null || bytes.Length == 0) { error = "Empty document."; return false; }
        if (bytes.Length > MaxDocumentBytes) { error = "Document exceeds size limit."; return false; }
        if (bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble)) { error = "UTF-8 BOM is not allowed."; return false; }

        try
        {
            _ = StrictUtf8.GetString(bytes);
            experiment = JsonSerializer.Deserialize(bytes, ExperimentJsonContext.Default.ExperimentV1);
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException or NotSupportedException)
        {
            error = "Failed strict JSON decoding.";
            return false;
        }

        if (experiment is null || !Validate(experiment, out error))
        {
            experiment = null;
            return false;
        }
        if (!JsonSerializer.SerializeToUtf8Bytes(experiment, ExperimentJsonContext.Default.ExperimentV1).AsSpan().SequenceEqual(bytes))
        {
            experiment = null;
            error = "Document is not in canonical JSON form.";
            return false;
        }
        return true;
    }

    public static bool TryDeserializeOutcome(byte[] bytes, out OutcomeV1? outcome, out string error)
    {
        outcome = null;
        error = "";
        if (bytes is null || bytes.Length == 0) { error = "Empty document."; return false; }
        if (bytes.Length > MaxDocumentBytes) { error = "Document exceeds size limit."; return false; }
        if (bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble)) { error = "UTF-8 BOM is not allowed."; return false; }

        try
        {
            _ = StrictUtf8.GetString(bytes);
            outcome = JsonSerializer.Deserialize(bytes, ExperimentJsonContext.Default.OutcomeV1);
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException or NotSupportedException)
        {
            error = "Failed strict JSON decoding.";
            return false;
        }

        if (outcome is null || !Validate(outcome, out error))
        {
            outcome = null;
            return false;
        }
        if (!JsonSerializer.SerializeToUtf8Bytes(outcome, ExperimentJsonContext.Default.OutcomeV1).AsSpan().SequenceEqual(bytes))
        {
            outcome = null;
            error = "Document is not in canonical JSON form.";
            return false;
        }
        return true;
    }

    public static bool Validate(ExperimentV1 e, out string error)
    {
        error = "";
        if (e is null) { error = "Experiment is null."; return false; }
        if (e.SchemaVersion != ExperimentV1.CurrentSchemaVersion) { error = "Unsupported ExperimentV1 schema version."; return false; }
        if (!SafeTokenRegex().IsMatch(e.ExperimentId ?? "") || !SafeTokenRegex().IsMatch(e.SessionId ?? ""))
        {
            error = "ExperimentId and SessionId must be valid identifiers.";
            return false;
        }
        if (e.CreatedAtUnix <= 0) { error = "CreatedAtUnix must be positive."; return false; }
        if (!SafeTokenRegex().IsMatch(e.WorkloadId ?? "") || !SemanticVersion.TryParse(e.WorkloadVersion, out _))
        {
            error = "WorkloadId and WorkloadVersion must be valid.";
            return false;
        }
        if (string.IsNullOrWhiteSpace(e.PrimaryEndpoint) || e.PrimaryEndpoint.Length > 64
            || string.IsNullOrWhiteSpace(e.Unit) || e.Unit.Length > 24
            || string.IsNullOrWhiteSpace(e.TargetRef) || e.TargetRef.Length > 160)
        {
            error = "Endpoint, unit or target reference is invalid.";
            return false;
        }
        if (!Enum.IsDefined(e.Direction)) { error = "Unknown comparison direction."; return false; }
        if (e.MinSamplesPerCondition < Comparison.MinSamples)
        {
            error = $"MinSamplesPerCondition must be at least {Comparison.MinSamples}.";
            return false;
        }
        if (!double.IsFinite(e.PracticalEffectThreshold) || e.PracticalEffectThreshold < 0)
        {
            error = "PracticalEffectThreshold must be finite and non-negative.";
            return false;
        }
        if (e.StabilityWindowHours is < 0 or > 24 * 30) { error = "StabilityWindowHours is out of bounds."; return false; }
        if (e.ReceiptIds is null || e.ReceiptIds.Count > MaxReceipts || e.ReceiptIds.Any(r => !SafeTokenRegex().IsMatch(r ?? "")))
        {
            error = "ReceiptIds is invalid or exceeds limit.";
            return false;
        }
        if (e.Environment is null || e.Environment.OsBuild < 22000
            || string.IsNullOrWhiteSpace(e.Environment.Edition)
            || string.IsNullOrWhiteSpace(e.Environment.Architecture)
            || string.IsNullOrWhiteSpace(e.Environment.BootType)
            || string.IsNullOrWhiteSpace(e.Environment.PowerSource)
            || string.IsNullOrWhiteSpace(e.Environment.UserSidHash))
        {
            error = "Environment fingerprint is incomplete or below Windows 11.";
            return false;
        }
        if (e.BaselineSamples is null || e.PostChangeSamples is null || e.ExcludedObservations is null)
        {
            error = "Sample collections must not be null.";
            return false;
        }
        if (e.BaselineSamples.Count > MaxSamplesPerSeries || e.PostChangeSamples.Count > MaxSamplesPerSeries || e.ExcludedObservations.Count > MaxSamplesPerSeries)
        {
            error = "Sample collection exceeds maximum size.";
            return false;
        }
        foreach (var s in e.BaselineSamples.Concat(e.PostChangeSamples))
        {
            if (s is null || s.ObservedAtUnix <= 0 || !double.IsFinite(s.Value) || !string.Equals(s.Unit, e.Unit, StringComparison.Ordinal))
            {
                error = "Sample contains invalid timestamp, non-finite value or mismatched unit.";
                return false;
            }
        }
        foreach (var ex in e.ExcludedObservations)
        {
            if (ex is null || ex.ObservedAtUnix <= 0 || string.IsNullOrWhiteSpace(ex.Reason) || ex.Reason.Length > 200)
            {
                error = "Excluded observation is malformed.";
                return false;
            }
        }
        return true;
    }

    public static bool Validate(OutcomeV1 o, out string error)
    {
        error = "";
        if (o is null) { error = "Outcome is null."; return false; }
        if (o.SchemaVersion != OutcomeV1.CurrentSchemaVersion) { error = "Unsupported OutcomeV1 schema version."; return false; }
        if (!SafeTokenRegex().IsMatch(o.ExperimentId ?? "")) { error = "Invalid ExperimentId."; return false; }
        if (!Enum.IsDefined(o.State) || !Enum.IsDefined(o.Stability) || !Enum.IsDefined(o.Performance))
        {
            error = "Outcome contains unknown status enum value.";
            return false;
        }
        if (o.ValidBeforeCount < 0 || o.ValidAfterCount < 0 || o.ExcludedCount < 0)
        {
            error = "Outcome counts cannot be negative.";
            return false;
        }
        if ((o.BeforeMedian.HasValue && !double.IsFinite(o.BeforeMedian.Value))
            || (o.AfterMedian.HasValue && !double.IsFinite(o.AfterMedian.Value))
            || (o.BeforeSpread.HasValue && (!double.IsFinite(o.BeforeSpread.Value) || o.BeforeSpread.Value < 0))
            || (o.AfterSpread.HasValue && (!double.IsFinite(o.AfterSpread.Value) || o.AfterSpread.Value < 0))
            || (o.Delta.HasValue && !double.IsFinite(o.Delta.Value)))
        {
            error = "Outcome numeric summaries must be finite.";
            return false;
        }
        if (o.AdverseSignals is null || o.AdverseSignals.Count > 64 || o.AdverseSignals.Any(string.IsNullOrWhiteSpace))
        {
            error = "AdverseSignals list is invalid.";
            return false;
        }
        return true;
    }
}
