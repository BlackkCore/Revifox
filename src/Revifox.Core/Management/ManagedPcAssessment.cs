namespace Revifox.Core;

/// <summary>One MDM enrollment as stored in the registry; any field may be null when it was missing or not the expected type.</summary>
public sealed record MdmEnrollment(string? ProviderId, long? EnrollmentType, long? EnrollmentState);

/// <summary>Raw management facts, each with its own status so "could not read" is never confused with "false".</summary>
/// <param name="MdmRegistered">Windows' own answer (IsDeviceRegisteredWithManagement); null only when it was not asked.</param>
public sealed record ManagementFacts(
    ReaderResult<bool> DomainJoined,
    ReaderResult<bool> AzureAdJoined,
    ReaderResult<bool> EnterpriseJoined,
    ReaderResult<IReadOnlyList<MdmEnrollment>> Enrollments,
    ReaderResult<bool>? MdmRegistered = null);

public enum ManagedPcState { Unmanaged, PossiblyManaged, Managed }

/// <summary>Reasons are short, machine-agnostic phrases (no account, tenant or PC names).</summary>
public sealed record ManagedPcAssessment(ManagedPcState State, IReadOnlyList<string> Reasons);
