using Revifox.Core;

namespace Revifox.Core.Tests;

public class ManagedPcClassifierTests
{
    private static ReaderResult<bool> No => ReaderResult<bool>.Ok(false);
    private static ReaderResult<bool> Yes => ReaderResult<bool>.Ok(true);
    private static ReaderResult<IReadOnlyList<MdmEnrollment>> List(params MdmEnrollment[] e) => ReaderResult<IReadOnlyList<MdmEnrollment>>.Ok(e);

    private static MdmEnrollment E(string? p, long? t, long? s) => new(p, t, s);

    private static ManagementFacts Facts(
        ReaderResult<bool>? domain = null, ReaderResult<bool>? aad = null, ReaderResult<bool>? ent = null,
        ReaderResult<IReadOnlyList<MdmEnrollment>>? enrollments = null) =>
        new(domain ?? No, aad ?? No, ent ?? No, enrollments ?? List());

    private static ManagedPcState State(ManagementFacts f) => ManagedPcClassifier.Classify(f).State;

    [Fact]
    public void ThisDevPcFacts_AreUnmanaged()
    {
        // Gate results ("Managed-PC detection"): three built-in authorities (types 30/31/28, state 1), nothing joined.
        var f = Facts(enrollments: List(
            E("Deploy Authority", 30, 1), E("Cloud Authority", 31, 1), E("Local Authority", 28, 1)));
        var a = ManagedPcClassifier.Classify(f);
        Assert.Equal(ManagedPcState.Unmanaged, a.State);
        Assert.Empty(a.Reasons);
    }

    [Fact] public void NoEnrollmentsNothingJoined_IsUnmanaged() => Assert.Equal(ManagedPcState.Unmanaged, State(Facts()));
    [Fact] public void DomainJoined_IsManaged() => Assert.Equal(ManagedPcState.Managed, State(Facts(domain: Yes)));
    [Fact] public void AzureAdJoined_IsManaged() => Assert.Equal(ManagedPcState.Managed, State(Facts(aad: Yes)));
    [Fact] public void EnterpriseJoined_IsManaged() => Assert.Equal(ManagedPcState.Managed, State(Facts(ent: Yes)));

    [Fact]
    public void IntuneStyleEnrollmentEnrolled_IsManaged()
    {
        var a = ManagedPcClassifier.Classify(Facts(enrollments: List(E("MS DM Server", 6, 1))));
        Assert.Equal(ManagedPcState.Managed, a.State);
        Assert.Single(a.Reasons);
    }

    [Theory]
    [InlineData("deploy authority", 30, 1)]
    [InlineData("CLOUD AUTHORITY", 31, 1)]
    [InlineData("Local Authority", 28, 1)]
    [InlineData("Local Authority", 999, 7)]
    [InlineData("Cloud Authority", null, null)]
    public void BuiltInAuthority_NeverCounts_WhateverCaseTypeOrState(string provider, int? type, int? state) =>
        Assert.Equal(ManagedPcState.Unmanaged, State(Facts(enrollments: List(E(provider, type, state)))));

    [Fact] public void UnknownProviderWithNullState_IsPossiblyManaged() =>
        Assert.Equal(ManagedPcState.PossiblyManaged, State(Facts(enrollments: List(E("Some MDM", 6, null)))));

    [Fact] public void UnknownProviderWithStateZero_IsPossiblyManaged() =>
        Assert.Equal(ManagedPcState.PossiblyManaged, State(Facts(enrollments: List(E("Some MDM", 6, 0)))));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void MissingProviderId_IsPossiblyManaged(string? provider) =>
        Assert.Equal(ManagedPcState.PossiblyManaged, State(Facts(enrollments: List(E(provider, 6, 1)))));

    [Fact] public void EnrollmentsDenied_IsPossiblyManaged() =>
        Assert.Equal(ManagedPcState.PossiblyManaged, State(Facts(enrollments: ReaderResult<IReadOnlyList<MdmEnrollment>>.Denied([]))));

    [Fact] public void EnrollmentsNotAvailable_IsPossiblyManaged() =>
        Assert.Equal(ManagedPcState.PossiblyManaged, State(Facts(enrollments: ReaderResult<IReadOnlyList<MdmEnrollment>>.NotAvailable([]))));

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void AnyUnreadableJoinFact_IsPossiblyManaged(int which)
    {
        var bad = ReaderResult<bool>.Denied();
        var f = which switch { 0 => Facts(domain: bad), 1 => Facts(aad: bad), _ => Facts(ent: ReaderResult<bool>.NotAvailable()) };
        Assert.Equal(ManagedPcState.PossiblyManaged, State(f));
    }

    [Fact]
    public void JoinedPlusUnreadableEnrollments_ManagedWins() =>
        Assert.Equal(ManagedPcState.Managed, State(Facts(domain: Yes, enrollments: ReaderResult<IReadOnlyList<MdmEnrollment>>.Denied([]))));

    [Fact]
    public void RealEnrollmentPlusBuiltIns_IsManaged() =>
        Assert.Equal(ManagedPcState.Managed, State(Facts(enrollments: List(E("Local Authority", 28, 1), E("MS DM Server", 6, 1)))));
}
