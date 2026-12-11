using System.Text.Json;
using System.Text.Json.Serialization;

namespace Revifox.Ipc.Contracts;

// Every enum on the wire is spelled by its exact PascalCase member name: no integers, no other casing, no undefined names.

/// <summary>What a client asks for. Closed: an unknown name fails deserialization.</summary>
[JsonConverter(typeof(StrictEnumConverter<RequestKind>))]
public enum RequestKind { Hello, ApplyBatch, UndoChange, GetStatus, Cancel, PlanSafeFixes, PlanBatch, PlanRevertAll, RevertAll, KeepCurrent, PlanUndoRun, UndoRun, RefreshCatalog }

[JsonConverter(typeof(StrictEnumConverter<ReplyKind>))]
public enum ReplyKind { Challenge, HelloAck, ApplyBatch, UndoChange, Status, Cancel, Error, PlanSafeFixes, PlanBatch, PlanRevertAll, RevertAll, KeepCurrent, PlanUndoRun, UndoRun, RefreshCatalog }

/// <summary>Closed set of measured health metrics that Safe-tier fixes may target (mirrors HealthScoreKind).</summary>
[JsonConverter(typeof(StrictEnumConverter<WireMetricKind>))]
public enum WireMetricKind { Responsiveness, Boot, MemoryPressure, Storage, Stability, BackgroundLoad }

[JsonConverter(typeof(StrictEnumConverter<WireOptimizationLevel>))]
public enum WireOptimizationLevel { Conservative, Balanced, Aggressive }

/// <summary>
/// The only way the server says "no". A closed code, never text: nothing the caller sent is ever echoed back (an attacker-controlled
/// string in an error reply would make the engine a reflector, and a log line a forgery).
/// </summary>
[JsonConverter(typeof(StrictEnumConverter<ErrorCode>))]
public enum ErrorCode
{
    /// <summary>Not parseable as a request of this protocol (framing, JSON, unknown member, bad shape, unknown kind).</summary>
    Malformed,
    /// <summary>Wrong or missing handshake nonce, or a request before the handshake.</summary>
    Unauthenticated,
    /// <summary>Sequence number out of order: a replayed or reordered request.</summary>
    Replay,
    /// <summary>Per-connection request cap reached.</summary>
    RateLimited,
    /// <summary>Another request is still running.</summary>
    Busy,
    /// <summary>An entry id the engine does not know.</summary>
    UnknownEntry,
    /// <summary>A target the engine did not enumerate, or a change id it never journalled.</summary>
    UnknownTarget,
    /// <summary>A parameter outside the entry's schema or the engine's range.</summary>
    InvalidParameter,
    /// <summary>The batch id was used before.</summary>
    DuplicateBatch,
    /// <summary>The request was cancelled before it started.</summary>
    Cancelled,
    /// <summary>The engine refuses to act (for example its journal failed its integrity check).</summary>
    EngineUnavailable,
    /// <summary>Anything else; details stay in the engine's own log.</summary>
    Internal,
    /// <summary>A live apply whose entries are missing a preview digest or no longer match it (state, catalog or parameters changed): preview again. Nothing ran.</summary>
    PreviewChanged,
    /// <summary>Unresolved crash-recovery or conflict journal states must be reviewed/resolved before starting new live changes.</summary>
    UnresolvedRecovery,
    /// <summary>The protected elevated confirmation UI denied, cancelled, or did not positively authorize the exact host-formed plan.</summary>
    ConsentDenied,
    /// <summary>The protected confirmation screen could not be shown (desktop, session or identity failure). The person never decided; nothing ran.</summary>
    ConsentUnavailable,
    /// <summary>The authorization window ended (or the request was withdrawn) before the person decided. Nothing ran.</summary>
    ConsentExpired,
    /// <summary>The engine has no fix list: the stored one failed verification (usually one left over from 1.0.x). Nothing is offered.</summary>
    CatalogRejected,
}

[JsonConverter(typeof(StrictEnumConverter<WireDisposition>))]
public enum WireDisposition { Planned, Executed, Refused, Skipped }

/// <summary>Mirror of the engine's change states (the engine maps by name; a test keeps both in sync).</summary>
[JsonConverter(typeof(StrictEnumConverter<WireChangeState>))]
public enum WireChangeState
{
    Planned, OriginalRecorded, Applying, Applied, Verified, VerifyFailed, RolledBack, Conflict, NotApplied, Reverted, NoLongerApplicable, Kept, Undoing,
}

/// <summary>Mirror of the engine's undo verdicts (mapped by name; kept in sync by a test).</summary>
[JsonConverter(typeof(StrictEnumConverter<WireUndoVerdict>))]
public enum WireUndoVerdict { Restore, AlreadyReverted, Conflict, NoLongerApplicable, PolicyControlled, Withheld, NotReversible, NotUndoable, Failed }

/// <summary>Mirror of the catalog tier the engine resolved for an entry (mapped by name; kept in sync by a test).</summary>
[JsonConverter(typeof(StrictEnumConverter<WireTier>))]
public enum WireTier { Safe, NeedsOk }

/// <summary>Mirror of the catalog reversibility the engine resolved for an entry (mapped by name; kept in sync by a test).</summary>
[JsonConverter(typeof(StrictEnumConverter<WireReversibility>))]
public enum WireReversibility { Reversible, PartlyReversible, NotReversible }

[JsonConverter(typeof(StrictEnumConverter<CancelOutcome>))]
public enum CancelOutcome { Cancelled, TooLate, NothingToCancel }

/// <summary>What the engine did with refreshed signed catalog metadata. Never text: the verifier's detailed reason stays in the engine.</summary>
[JsonConverter(typeof(StrictEnumConverter<CatalogRefreshOutcome>))]
public enum CatalogRefreshOutcome { Refreshed, Rejected, Unavailable }

internal sealed class StrictEnumConverter<T> : JsonConverter<T> where T : struct, Enum
{
    public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String) throw new JsonException("Expected a string.");
        var text = reader.GetString();
        if (text is not null && Enum.TryParse<T>(text, ignoreCase: false, out var value) && Enum.IsDefined(value) && Enum.GetName(value) == text)
            return value;
        throw new JsonException("Not a valid member.");
    }

    public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options) =>
        writer.WriteStringValue(Enum.GetName(value) ?? throw new JsonException("Undefined enum value."));
}
