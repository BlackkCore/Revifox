using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows.Tests;

public class ManagedPcReaderTests
{
    private const RegistryHive H = RegistryHive.LocalMachine;
    private const RegistryView V = RegistryView.Registry64;
    private const string Enr = @"SOFTWARE\Microsoft\Enrollments";
    private const string Tcpip = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    private const string Cdj = @"SYSTEM\CurrentControlSet\Control\CloudDomainJoin";

    private static FakeRegistryReader Enrollment(FakeRegistryReader r, string id, string? provider, object? type, object? state, params string[] extraValues)
    {
        r.AddKey(H, V, $@"{Enr}\{id}");
        if (provider is not null) r.SetValue(H, V, $@"{Enr}\{id}", "ProviderID", provider);
        if (type is not null) r.SetValue(H, V, $@"{Enr}\{id}", "EnrollmentType", type);
        if (state is not null) r.SetValue(H, V, $@"{Enr}\{id}", "EnrollmentState", state);
        foreach (var v in extraValues) r.SetValue(H, V, $@"{Enr}\{id}", v, "x");
        return r;
    }

    /// <summary>Mirrors the probed shape of the unmanaged dev PC (2026-11-29): 3 authorities, 29 provider-less GUID entries
    /// (types 1/2/10/11/18/29/32, state 1, some with Altitude/Precedence) and a ValidNodePaths key with only NodePathN values.</summary>
    private static FakeRegistryReader DevPcLike()
    {
        var r = new FakeRegistryReader();
        r.SetValue(H, V, Tcpip, "Domain", "").SetValue(H, V, Tcpip, "NV Domain", "");
        r.AddKey(H, V, Cdj); // key exists, no JoinInfo/TenantInfo below it
        Enrollment(r, "authority-deploy", "Deploy Authority", 30, 1);
        Enrollment(r, "authority-cloud", "Cloud Authority", 31, 1);
        Enrollment(r, "authority-local", "Local Authority", 28, 1);
        var types = new[] { 1, 1, 2, 10, 11, 18, 29, 32 };
        for (var i = 0; i < 28; i++) Enrollment(r, $"guid-{i}", null, types[i % types.Length], 1, i % 2 == 0 ? new[] { "Altitude" } : []);
        Enrollment(r, "guid-prec", null, 1, 1, "Precedence");
        r.SetValue(H, V, $@"{Enr}\ValidNodePaths", "NodePath1", @"./Device/Vendor/MSFT/Policy");
        return r;
    }

    private static ManagedPcAssessment Assess(ReaderResult<ManagementFacts> r) => ManagedPcClassifier.Classify(r.Data);

    [Fact]
    public void DevPcShape_EndToEnd_IsUnmanaged()
    {
        var r = ManagedPcReader.Read(DevPcLike());
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(3, r.Data.Enrollments.Data.Count); // provider-less and ValidNodePaths entries are skipped
        Assert.Equal(ManagedPcState.Unmanaged, Assess(r).State);
    }

    [Fact]
    public void RealIntuneStyleEntry_AddedToDevPcShape_IsManaged()
    {
        var reg = Enrollment(DevPcLike(), "intune", "MS DM Server", 6, 1);
        Assert.Equal(ManagedPcState.Managed, Assess(ManagedPcReader.Read(reg)).State);
    }

    [Fact]
    public void ProviderlessEntryWithMdmMarkerValue_IsKeptAsUnknownShape_PossiblyManaged()
    {
        var reg = Enrollment(DevPcLike(), "odd", null, 6, 1, "DiscoveryServiceFullURL");
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(ManagedPcReader.Read(reg)).State);
    }

    [Theory]
    [InlineData("TenantId")]
    [InlineData("DMPCertThumbPrint")]
    [InlineData("Server")]
    public void ProviderlessEntryWithUnknownExtraValue_IsKept_PossiblyManaged(string extra)
    {
        var reg = Enrollment(DevPcLike(), "vendor", null, 6, 1, extra);
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(ManagedPcReader.Read(reg)).State);
    }

    [Fact]
    public void ProviderlessEntryWithNoValues_IsSkipped()
    {
        var reg = DevPcLike().AddKey(H, V, $@"{Enr}\empty");
        Assert.Equal(ManagedPcState.Unmanaged, Assess(ManagedPcReader.Read(reg)).State);
    }

    // An unmanaged PC: Windows 11 Pro 26H1 (28000.3620): no join of any kind, Windows says "not registered with management", yet this record.
    private static FakeRegistryReader SetupAuthorityPc() => Enrollment(DevPcLike(), "setup", "Setup Authority", 33, 1);
    private static ReaderResult<bool> NotJoined() => ReaderResult<bool>.Ok(false);
    private static ReaderResult<bool> Registered() => ReaderResult<bool>.Ok(true);
    private static ReaderResult<bool> NotRegistered() => ReaderResult<bool>.Ok(false);
    private static ReaderResult<bool> CheckUnavailable() => ReaderResult<bool>.NotAvailable();

    [Fact]
    public void SetupAuthorityRecord_WhenWindowsSaysNotRegistered_IsUnmanaged()
    {
        var r = ManagedPcReader.Read(SetupAuthorityPc(), NotJoined, NotRegistered);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Contains(r.Data.Enrollments.Data, e => e is { ProviderId: "Setup Authority", EnrollmentType: 33, EnrollmentState: 1 });
        Assert.Empty(Assess(r).Reasons);
        Assert.Equal(ManagedPcState.Unmanaged, Assess(r).State);
    }

    [Fact]
    public void GenuinelyManagedPc_StaysManaged()
    {
        var intune = Enrollment(DevPcLike(), "intune", "MS DM Server", 6, 1);
        Assert.Equal(ManagedPcState.Managed, Assess(ManagedPcReader.Read(intune, NotJoined, Registered)).State);
        // Windows' "registered" counts even with no recognisable record; a join counts even when Windows says "not registered".
        Assert.Equal(ManagedPcState.Managed, Assess(ManagedPcReader.Read(DevPcLike(), NotJoined, Registered)).State);
        Assert.Equal(ManagedPcState.Managed, Assess(ManagedPcReader.Read(SetupAuthorityPc(), () => ReaderResult<bool>.Ok(true), NotRegistered)).State);
        var aad = SetupAuthorityPc().AddKey(H, V, $@"{Cdj}\JoinInfo\thumb");
        Assert.Equal(ManagedPcState.Managed, Assess(ManagedPcReader.Read(aad, NotJoined, NotRegistered)).State);
    }

    [Fact]
    public void WindowsCheckUnavailable_KeepsApplyBlocked()
    {
        var record = ManagedPcReader.Read(SetupAuthorityPc(), NotJoined, CheckUnavailable);
        Assert.Equal(SourceStatus.NotAvailable, record.Status);
        Assert.Equal(ManagedPcState.Managed, Assess(record).State);
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(ManagedPcReader.Read(DevPcLike(), NotJoined, CheckUnavailable)).State);
    }

    [Fact]
    public void UnclearRecordsStayBlocked_EvenWhenWindowsSaysNotRegistered()
    {
        var oddState = Enrollment(DevPcLike(), "odd", "Some MDM", 6, 0);
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(ManagedPcReader.Read(oddState, NotJoined, NotRegistered)).State);
        var unknownShape = Enrollment(DevPcLike(), "vendor", null, 6, 1, "TenantId");
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(ManagedPcReader.Read(unknownShape, NotJoined, NotRegistered)).State);
        var denied = SetupAuthorityPc().Deny(H, V, Enr);
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(ManagedPcReader.Read(denied, NotJoined, NotRegistered)).State);
    }

    [Theory]
    [InlineData(0, 0, true, false)]
    [InlineData(0, 1, true, true)]
    [InlineData(unchecked((int)0x80070005), 0, false, false)]
    [InlineData(1, 1, false, false)]
    public void MapRegistrationResult_OnlySuccessIsAnAnswer(int result, int registered, bool ok, bool isRegistered)
    {
        var r = ManagedPcReader.MapRegistrationResult(result, registered);
        Assert.Equal(ok ? SourceStatus.Ok : SourceStatus.NotAvailable, r.Status);
        if (ok) Assert.Equal(isRegistered, r.Data);
    }

    [Theory]
    [InlineData(0, false, false)]
    [InlineData(1, true, false)]
    [InlineData(2, true, false)]
    [InlineData(3, true, true)]
    [InlineData(4, false, false)]
    [InlineData(-1, false, false)]
    public void MapJoinStatus_OnlyKnownStatusesAreOk(int status, bool ok, bool joined)
    {
        var r = ManagedPcReader.MapJoinStatus(status);
        Assert.Equal(ok ? SourceStatus.Ok : SourceStatus.NotAvailable, r.Status);
        Assert.Equal(joined, r.Data);
    }

    [Fact]
    public void UnknownApiStatus_FallsBackToRegistry()
    {
        var reg = DevPcLike().SetValue(H, V, Tcpip, "Domain", "corp.example");
        Assert.True(ManagedPcReader.Read(reg, () => ManagedPcReader.MapJoinStatus(0)).Data.DomainJoined.Data);
    }

    [Fact]
    public void DeniedChildEnrollmentKey_IsNotSkipped_PossiblyManaged()
    {
        var reg = DevPcLike().Deny(H, V, $@"{Enr}\guid-3");
        var r = ManagedPcReader.Read(reg);
        Assert.Equal(SourceStatus.AccessDenied, r.Data.Enrollments.Status);
        Assert.Equal(SourceStatus.AccessDenied, r.Status);
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(r).State);
    }

    [Fact]
    public void EnrollmentStateStoredAsString_IsNullState_PossiblyManaged()
    {
        var reg = Enrollment(DevPcLike(), "weird", "Some MDM", 6, "1");
        var r = ManagedPcReader.Read(reg);
        Assert.Contains(r.Data.Enrollments.Data, e => e.ProviderId == "Some MDM" && e.EnrollmentState is null);
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(r).State);
    }

    [Fact]
    public void EnrollmentsKeyMissing_IsNotAvailable_PossiblyManaged()
    {
        var r = ManagedPcReader.Read(new FakeRegistryReader().SetValue(H, V, Tcpip, "Domain", ""));
        Assert.Equal(SourceStatus.NotAvailable, r.Data.Enrollments.Status);
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(r).State);
    }

    [Fact]
    public void EnrollmentsKeyDenied_PossiblyManaged()
    {
        var r = ManagedPcReader.Read(DevPcLike().Deny(H, V, Enr));
        Assert.Equal(SourceStatus.AccessDenied, r.Data.Enrollments.Status);
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(r).State);
    }

    [Fact]
    public void MissingJoinKeys_AreOkFalse()
    {
        var r = ManagedPcReader.Read(new FakeRegistryReader().SetValue(H, V, Tcpip, "Domain", ""));
        Assert.Equal(SourceStatus.Ok, r.Data.AzureAdJoined.Status);
        Assert.False(r.Data.AzureAdJoined.Data);
        Assert.Equal(SourceStatus.Ok, r.Data.EnterpriseJoined.Status);
        Assert.False(r.Data.EnterpriseJoined.Data);
    }

    [Fact]
    public void JoinInfoSubkey_MeansAzureAdJoined_AndTenantInfoSubkey_MeansEnterpriseJoined()
    {
        var aad = ManagedPcReader.Read(DevPcLike().AddKey(H, V, $@"{Cdj}\JoinInfo\thumb"));
        Assert.True(aad.Data.AzureAdJoined.Data);
        Assert.Equal(ManagedPcState.Managed, Assess(aad).State);
        var ent = ManagedPcReader.Read(DevPcLike().AddKey(H, V, $@"{Cdj}\TenantInfo\tenant"));
        Assert.True(ent.Data.EnterpriseJoined.Data);
        Assert.Equal(ManagedPcState.Managed, Assess(ent).State);
    }

    [Fact]
    public void DeniedJoinInfo_IsDenied_PossiblyManaged()
    {
        var r = ManagedPcReader.Read(DevPcLike().Deny(H, V, $@"{Cdj}\JoinInfo"));
        Assert.Equal(SourceStatus.AccessDenied, r.Data.AzureAdJoined.Status);
        Assert.Equal(ManagedPcState.PossiblyManaged, Assess(r).State);
    }

    [Fact]
    public void DomainFromRegistry_NonEmptyIsJoined_EmptyIsNot_UnreadableIsNotAvailable()
    {
        var joined = ManagedPcReader.Read(new FakeRegistryReader().SetValue(H, V, Tcpip, "Domain", "corp.example"));
        Assert.True(joined.Data.DomainJoined.Data);
        var nv = ManagedPcReader.Read(new FakeRegistryReader().SetValue(H, V, Tcpip, "Domain", "").SetValue(H, V, Tcpip, "NV Domain", "corp.example"));
        Assert.True(nv.Data.DomainJoined.Data);
        var none = ManagedPcReader.Read(DevPcLike());
        Assert.Equal(SourceStatus.Ok, none.Data.DomainJoined.Status);
        Assert.False(none.Data.DomainJoined.Data);
        var missing = ManagedPcReader.Read(new FakeRegistryReader());
        Assert.Equal(SourceStatus.NotAvailable, missing.Data.DomainJoined.Status);
    }

    [Fact]
    public void DomainApi_OkResultWins_OtherwiseRegistryFallback()
    {
        var reg = DevPcLike().SetValue(H, V, Tcpip, "Domain", "manual.suffix"); // a manual DNS suffix is not a domain join
        Assert.False(ManagedPcReader.Read(reg, () => ReaderResult<bool>.Ok(false)).Data.DomainJoined.Data);
        Assert.True(ManagedPcReader.Read(DevPcLike(), () => ReaderResult<bool>.Ok(true)).Data.DomainJoined.Data);
        Assert.True(ManagedPcReader.Read(reg, () => ReaderResult<bool>.NotAvailable()).Data.DomainJoined.Data); // fallback
    }

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_ThisPcIsUnmanaged()
    {
        // docs/gate-test/results.md "Managed-PC detection": unmanaged personal PC, 3 built-in authorities (Deploy/Cloud/Local), not domain/AAD/enterprise joined.
        var r = ManagedPcReader.ReadThisPc();
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(ManagedPcState.Unmanaged, Assess(r).State);
        Assert.Equal(SourceStatus.Ok, r.Data.DomainJoined.Status);
    }
}
