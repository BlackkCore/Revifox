using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Engine.Windows;
using Revifox.Ipc.Contracts;

namespace Revifox.Engine.Windows.Tests;

/// <summary>In-memory Run values per scope; counts every write. Nothing real is read or written.</summary>
internal sealed class FakeStartupEntryStore : IStartupEntryStore
{
    private readonly List<(RunScope Scope, string Name, string Command, EnabledState State, bool Microsoft)> _items = [];

    public List<(RunScope Scope, string Name, EnabledState State)> Writes { get; } = [];

    public FakeStartupEntryStore Add(RunScope scope, string name, string command = "c:\\apps\\x.exe", EnabledState state = EnabledState.Enabled, bool microsoft = false)
    {
        _items.Add((scope, name, command, state, microsoft));
        return this;
    }

    private int Index(RunScope scope, string name) =>
        _items.FindIndex(i => i.Scope == scope && string.Equals(i.Name, name, StringComparison.OrdinalIgnoreCase));

    public StartupEntryObservation? Probe(RunScope scope, string name)
    {
        if (SecurityDenyList.IsProtected(name) || Index(scope, name) is var at && at < 0) return null;
        var i = _items[at];
        return new(true, i.State, i.Command, i.Microsoft, false, $"image:{scope}-{i.Command.Replace('\\', '/')},policy:none");
    }

    public AdapterResult SetEnabled(RunScope scope, string name, EnabledState state)
    {
        var at = Index(scope, name);
        if (at < 0) return AdapterResult.NotApplicable("gone");
        Writes.Add((scope, name, state));
        _items[at] = _items[at] with { State = state };
        return AdapterResult.Ok;
    }

    public IReadOnlyList<DiscoveredStartup> Enumerate() =>
        _items.Select(i => Probe(i.Scope, i.Name) is { } o
            ? new DiscoveredStartup(i.Scope, i.Name, StartupTargetToken.For(i.Scope, i.Name), o.State, o.PublisherIsMicrosoft, o.PolicyControlled, o.Fingerprint) : null)
            .OfType<DiscoveredStartup>().ToList();
}

public class StartupDiscoveryTests
{
    private const string TemplateId = "disable-discovered-startup-item";
    private const string EngineSid = "S-1-5-21-1-2-3-1001";

    private static DisableStartupEntry Op(string id, EnabledState state = EnabledState.Disabled) => new() { Entry = new EngineTargetId(id), State = state };

    private static string BoundId(RunScope scope, string name) => StartupBinder.TargetIdFor(StartupTargetToken.For(scope, name));

    private static WindowsSystemAdapter Adapter(IStartupEntryStore store) => new(new FakeRegistryHandleStore(), startup: store);

    private static AdapterResult Disable(WindowsSystemAdapter adapter, DisableStartupEntry op) =>
        adapter.Apply(op, MutationPrecondition.Expecting(adapter.Detect(op)));

    // ------------------------------------------------------------ legacy name-based API stays safe

    [Fact]
    public void A_name_held_by_two_scopes_is_ambiguous_for_the_name_based_api_and_nothing_is_written()
    {
        var fake = new FakeStartupEntryStore().Add(RunScope.CurrentUser, "Foo").Add(RunScope.Machine64, "Foo");
        IStartupEntryStore store = fake;   // the name-based members are interface defaults: hold the interface type

        Assert.Null(store.Probe("Foo"));
        var set = store.SetEnabled("Foo", EnabledState.Disabled);
        Assert.Equal(AdapterOutcome.Failed, set.Outcome);
        Assert.Contains("ambiguous", set.Reason);
        Assert.Empty(fake.Writes);

        var adapter = Adapter(store);
        Assert.Null(adapter.Find(OperationKind.DisableStartupEntry, "Foo"));
        var op = Op("Foo");
        Assert.Equal(Vocabulary.Absent, adapter.Detect(op).Value);
        Assert.NotEqual(AdapterOutcome.Ok, Disable(adapter, op).Outcome);
        Assert.Empty(fake.Writes);
    }

    [Fact]
    public void A_name_held_by_one_scope_keeps_working_for_existing_catalog_entries()
    {
        var fake = new FakeStartupEntryStore().Add(RunScope.Machine32, "Foo");
        var adapter = Adapter(fake);
        var op = Op("Foo");

        Assert.NotNull(adapter.Find(OperationKind.DisableStartupEntry, "Foo"));
        Assert.Equal(AdapterOutcome.Ok, Disable(adapter, op).Outcome);
        Assert.Equal([(RunScope.Machine32, "Foo", EnabledState.Disabled)], fake.Writes);
    }

    [Fact]
    public void Protected_names_are_never_found_by_either_api()
    {
        var fake = new FakeStartupEntryStore().Add(RunScope.Machine64, "SecurityHealth");
        IStartupEntryStore store = fake;
        Assert.Null(store.Probe("SecurityHealth"));
        Assert.Equal(AdapterOutcome.Failed, store.SetEnabled("SecurityHealth", EnabledState.Disabled).Outcome);
        Assert.Empty(fake.Writes);
    }

    [Fact]
    public void A_legacy_name_never_reaches_hkcu_when_the_caller_is_another_user()
    {
        var fake = new FakeStartupEntryStore().Add(RunScope.CurrentUser, "Steam");
        var other = new WindowsSystemAdapter(new FakeRegistryHandleStore(), startup: fake, callerIsEngineUser: false);
        Assert.Null(other.Find(OperationKind.DisableStartupEntry, "Steam"));
        Assert.NotEqual(AdapterOutcome.Ok, Disable(other, Op("Steam")).Outcome);
        Assert.Empty(fake.Writes);

        fake.Add(RunScope.Machine64, "Steam");   // the machine-wide value is the only one this caller may touch: not ambiguous for them
        Assert.Equal(AdapterOutcome.Ok, Disable(other, Op("Steam")).Outcome);
        Assert.Equal([(RunScope.Machine64, "Steam", EnabledState.Disabled)], fake.Writes);

        var same = new WindowsSystemAdapter(new FakeRegistryHandleStore(), startup: new FakeStartupEntryStore().Add(RunScope.CurrentUser, "Steam"), callerIsEngineUser: true);
        Assert.NotNull(same.Find(OperationKind.DisableStartupEntry, "Steam"));
    }

    [Theory]
    [InlineData(@"""%ProgramFiles%\Windows Defender\MSASCuiL.exe""", true)]
    [InlineData(@"C:\Program Files (x86)\Windows Mail\wab.exe /x", true)]
    [InlineData(@"C:\Program Files\WindowsApps\Contoso.App_1.0_x64__abc\app.exe", false)]
    [InlineData(@"""C:\Program Files (x86)\Steam\steam.exe"" -silent", false)]
    public void A_run_value_is_hidden_by_its_command_not_only_by_its_name(string command, bool hidden)
    {
        Assert.Equal(hidden, WindowsStartupEntryStore.IsHiddenCommand(command));
        if (hidden) Assert.True(WindowsServiceControlStore.LooksLikeWindowsOrMicrosoftBinary(command));
    }

    [Fact]
    public void A_per_user_registry_setting_is_refused_when_the_caller_is_another_user()
    {
        const string subKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize";
        var store = new FakeRegistryHandleStore().SeedDword(Microsoft.Win32.RegistryHive.CurrentUser, subKey, "EnableTransparency", 1);
        var op = new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.TransparencyKey), Value = 0 };

        var other = new WindowsSystemAdapter(store, callerIsEngineUser: false);
        Assert.Null(other.Find(OperationKind.SetRegistryValue, op.Setting.Value));
        var applied = other.Apply(op, MutationPrecondition.Expecting(new StateSnapshot(OperationKind.SetRegistryValue, op.Setting.Value, "dword:1")));
        Assert.Equal(AdapterOutcome.Failed, applied.Outcome);
        Assert.Contains("per-user", applied.Reason);
        Assert.Equal(0, store.WriteCount);

        Assert.NotNull(new WindowsSystemAdapter(store).Find(OperationKind.SetRegistryValue, op.Setting.Value));                             // unknown caller: unchanged
        Assert.NotNull(new WindowsSystemAdapter(store, callerIsEngineUser: true).Find(OperationKind.SetRegistryValue, op.Setting.Value));
    }

    // ------------------------------------------------------------ bound ids act on exactly their scope

    [Fact]
    public void A_bound_id_is_scope_bound_and_never_touches_the_other_scope_with_the_same_name()
    {
        var fake = new FakeStartupEntryStore().Add(RunScope.CurrentUser, "Foo").Add(RunScope.Machine64, "Foo");
        var adapter = Adapter(fake);
        var op = Op(BoundId(RunScope.Machine64, "Foo"));

        Assert.NotNull(adapter.Find(OperationKind.DisableStartupEntry, op.Entry.Value));
        Assert.Equal(AdapterOutcome.Ok, Disable(adapter, op).Outcome);
        Assert.Equal([(RunScope.Machine64, "Foo", EnabledState.Disabled)], fake.Writes);

        var undo = adapter.Undo(Op(op.Entry.Value, EnabledState.Enabled), new StateSnapshot(OperationKind.DisableStartupEntry, op.Entry.Value, "enabled:Enabled"),
            MutationPrecondition.Expecting(adapter.Detect(op)));
        Assert.Equal(AdapterOutcome.Ok, undo.Outcome);
        Assert.Equal(RunScope.Machine64, fake.Writes[^1].Scope);
        Assert.All(fake.Writes, w => Assert.Equal(RunScope.Machine64, w.Scope));
    }

    [Fact]
    public void A_bound_id_nobody_enumerated_is_absent_and_not_enumerated()
    {
        var fake = new FakeStartupEntryStore().Add(RunScope.Machine64, "Foo");
        var adapter = Adapter(fake);
        var unknown = BoundId(RunScope.CurrentUser, "Foo");

        Assert.Null(adapter.Find(OperationKind.DisableStartupEntry, unknown));
        Assert.Equal(Vocabulary.Absent, adapter.Detect(Op(unknown)).Value);
        Assert.Empty(fake.Writes);
    }

    // ------------------------------------------------------------ template end to end, dry-run only

    private static CatalogEntry Template() =>
        new()
        {
            Id = TemplateId,
            Title = "Stop a startup program from starting with Windows",
            Explanation = "Turns off one program that starts when you sign in. It stays installed and you can turn it back on at any time.",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.ThirdParty,
            OemRole = OemRole.UnknownOem,
            Compatibility = new Compatibility { FeatureVersions = ["11-26H2"], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            DependencyChecks = [],
            TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }],
            Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Pro] }],
            Operations = [Op("discovered-run-entry"), Op("discovered-run-entry", EnabledState.Enabled)],
            Detect = [Op("discovered-run-entry")],
            Apply = [Op("discovered-run-entry")],
            Verify = [Op("discovered-run-entry")],
            Undo = [Op("discovered-run-entry", EnabledState.Enabled)],
            TargetTemplate = TargetTemplate.DiscoveredRunEntry,
        };

    [Fact]
    public void The_default_handler_path_binds_through_the_windows_adapter_and_makes_no_store_write()
    {
        var fake = new FakeStartupEntryStore().Add(RunScope.CurrentUser, "Foo Updater").Add(RunScope.Machine64, "Foo Updater");
        var adapter = Adapter(fake);
        using var dir = new TempEngineDir();
        using var journal = ChangeJournal.Open(dir);
        var pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));
        var handler = new RequestHandler(journal, adapter, adapter, TestCatalog.PassingPreflight, new InMemoryEngineCatalog([Template()]),
            new EngineIpcSettings { FeatureVersion = "11-26H2", Pc = pc }, startup: new StartupBindingSource(fake, EngineSid, EngineSid));

        var token = StartupTargetToken.For(RunScope.Machine64, "Foo Updater");
        var reply = handler.ApplyBatch(new ApplyBatchBody
        {
            BatchId = "b1", EntryIds = [TemplateId], ApprovedEntryIds = [TemplateId], Parameters = [],
            StartupTargets = [new StartupTarget { EntryId = TemplateId, Token = token }],
        }, CancellationToken.None);

        Assert.True(reply.DryRun);
        Assert.Equal(WireDisposition.Planned, Assert.Single(reply.Entries).Disposition);
        Assert.Empty(fake.Writes);
        Assert.Equal(StartupBinder.TargetIdFor(token), OperationInfo.TargetOf(Assert.Single(journal.Changes("b1")).Operation));
    }

    [Fact]
    public void The_factory_leaves_startup_templates_unbound_without_a_caller_sid()
    {
        using var dir = new TempEngineDir();
        using var journal = ChangeJournal.Open(dir);
        var pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));
        var handler = WindowsEngineFactory.CreateRequestHandler(journal, new InMemoryEngineCatalog([Template()]),
            new EngineIpcSettings { FeatureVersion = "11-26H2", Pc = pc }, preflight: TestCatalog.PassingPreflight);   // rejected before any adapter call
        var rejected = Assert.Throws<Revifox.Ipc.Server.RequestRejectedException>(() => handler.ApplyBatch(new ApplyBatchBody
        {
            BatchId = "b1", EntryIds = [TemplateId], ApprovedEntryIds = [TemplateId], Parameters = [],
            StartupTargets = [new StartupTarget { EntryId = TemplateId, Token = StartupTargetToken.For(RunScope.Machine64, "Foo") }],
        }, CancellationToken.None));
        Assert.Equal(ErrorCode.UnknownTarget, rejected.Code);
    }
}
