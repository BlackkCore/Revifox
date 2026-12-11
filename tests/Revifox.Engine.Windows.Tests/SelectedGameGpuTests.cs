using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Engine.Windows;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Engine.Windows.Tests;

/// <summary>User-selected game GPU targeting: the path is untrusted text, the host decides what it names, and consent, preview and apply all pin the same file.</summary>
public sealed class SelectedGameGpuTests
{
    private const string Game = @"C:\Games\Lab Game\labgame.exe";
    private const string Template = "run-selected-game-on-high-performance-gpu";

    private sealed class World
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string Hash = "AA11";
        public string Signer = "";
        public bool Openable = true;
        public int Opened, Released;

        private sealed class Held(World world) : IDisposable { public void Dispose() => world.Released++; }

        public GpuAppResolver Resolver() => new(preferenceNames: () => Values.Keys.ToList(), openSelected: path =>
        {
            if (!Openable || !GpuExecutablePath.IsWellFormed(path)) return null;
            Opened++;
            return new SelectedExecutable(path, new ExecutableIdentity(Signer, Hash), new Held(this));
        });

        public WindowsSystemAdapter Adapter(bool? sameUser = true, string? account = null) => new(callerIsEngineUser: sameUser, gpuApps: Resolver(),
            perAppGpu: new WindowsPerAppGpuPreferenceStore(sameUser, p => Values.GetValueOrDefault(p), (p, v) => Values[p] = v, p => Values.Remove(p)))
        { FixtureAccount = account };
    }

    private static CatalogEntry TemplateEntry(string id = Template, bool template = true)
    {
        var app = new EngineTargetId(template ? TemplateTargets.SelectedGamePlaceholder : "plain_app");
        var apply = new SetPerAppGpuPreference { App = app, Preference = GpuPreferenceMode.HighPerformance };
        var undo = apply with { Preference = GpuPreferenceMode.SystemDefault };
        return new CatalogEntry
        {
            Id = id, Title = id, Explanation = id, Tier = Tier.NeedsOk, Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.ThirdParty, OemRole = OemRole.UnknownOem, DependencyChecks = [],
            Compatibility = new Compatibility { FeatureVersions = ["11-25H2"], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            Validation = [new ValidationRecord { FeatureVersion = "11-25H2", Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
            TestedOn = [new TestedBuild { FeatureVersion = "11-25H2", Build = 26200 }],
            Operations = [apply, undo], Detect = [apply], Apply = [apply], Verify = [apply], Undo = [undo],
            TargetTemplate = template ? TargetTemplate.SelectedGame : null,
        };
    }

    private static RequestHandler Handler(ChangeJournal journal, WindowsSystemAdapter adapter, List<AuthorizedPlanV1> plans, bool approve = true, CatalogEntry? entry = null)
    {
        var settings = new EngineIpcSettings
        {
            FeatureVersion = "11-25H2",
            Pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, [])),
            DryRun = false, ExplicitOptIn = true, AllowLiveRecovery = true, RequireExactTupleAdmission = false,
            RequireProtectedConsent = true, ReleaseEpoch = 1, CatalogEpoch = 1, PolicyEpoch = 1,
            ConsentGate = new Gate(plan =>
            {
                plans.Add(plan);
                return approve ? ProtectedConsentReceipt.Approve(plan, DateTimeOffset.UtcNow) : ProtectedConsentReceipt.Deny(plan, "declined", DateTimeOffset.UtcNow);
            }),
            ConnectionNonce = "conn-game-001", RequesterSid = "S-1-5-21-1001", RequesterLogonId = "LUID-1001", RequesterSessionId = 1,
            TargetAccountSid = "S-1-5-21-1001", ElevatedActorSid = "S-1-5-21-1001",
        };
        return new RequestHandler(journal, adapter, adapter, new PassPreflight(), new InMemoryEngineCatalog([entry ?? TemplateEntry()]), settings);
    }

    private static ApplyBatchBody Body(string batch, string path = Game, string entry = Template, string? digest = null) => new()
    {
        BatchId = batch, EntryIds = [entry], ApprovedEntryIds = [entry], Parameters = [], GpuTargets = [new GpuTarget { EntryId = entry, Path = path }],
        PreviewDigests = digest is null ? null : [new EntryDigest { EntryId = entry, Digest = digest }],
    };

    private static (EntryResult Plan, EntryResult Applied) Run(RequestHandler handler, string run, string path = Game)
    {
        var ct = TestContext.Current.CancellationToken;
        var plan = handler.PlanBatch(Body("plan-" + run, path), ct).Entries[0];
        return (plan, handler.ApplyBatch(Body("apply-" + run, path, digest: plan.Digest), ct).Entries[0]);
    }

    [Fact]
    public void A_chosen_game_is_bound_by_the_host_consent_names_it_and_undo_restores_the_exact_original()
    {
        var world = new World();
        world.Values[Game] = "AutoHDREnable=1;GpuPreference=1;";
        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var plans = new List<AuthorizedPlanV1>();
        var handler = Handler(journal, world.Adapter(), plans);

        var (_, applied) = Run(handler, "one");

        Assert.Equal(WireDisposition.Executed, applied.Disposition);
        Assert.Equal("AutoHDREnable=1;GpuPreference=2;", world.Values[Game]);
        var item = Assert.Single(plans).Items[0];
        Assert.Contains(Game, item.TargetKey);
        Assert.Contains("not signed", item.TargetKey);
        Assert.Contains("AA11", item.TargetKey);
        Assert.StartsWith("gpu-selected-", journal.Get(applied.Changes[0].ChangeId!)!.Target.Target);
        Assert.Equal(world.Opened, world.Released); // every file held open for a request is released when it ends

        handler.UndoChange(new UndoChangeBody { ChangeId = applied.Changes[0].ChangeId!, RestoreAnyway = false }, TestContext.Current.CancellationToken);
        Assert.Equal("AutoHDREnable=1;GpuPreference=1;", world.Values[Game]);
    }

    [Fact]
    public void A_file_that_changes_between_preview_and_apply_refuses_the_batch_and_writes_nothing()
    {
        var world = new World();
        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var handler = Handler(journal, world.Adapter(), []);
        var ct = TestContext.Current.CancellationToken;
        var plan = handler.PlanBatch(Body("plan-swap"), ct).Entries[0];

        world.Hash = "DD44";

        var ex = Assert.Throws<RequestRejectedException>(() => handler.ApplyBatch(Body("apply-swap", digest: plan.Digest), ct));
        Assert.Equal(ErrorCode.PreviewChanged, ex.Code);
        Assert.Empty(world.Values);
        Assert.Equal(world.Opened, world.Released);
    }

    [Fact]
    public void A_program_the_host_cannot_verify_is_refused_for_that_entry_and_nothing_is_written()
    {
        var world = new World { Openable = false };
        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var handler = Handler(journal, world.Adapter(), []);

        var plan = handler.PlanBatch(Body("plan-bad"), TestContext.Current.CancellationToken).Entries[0];

        Assert.Equal(WireDisposition.Refused, plan.Disposition);
        Assert.Empty(world.Values);
    }

    [Fact]
    public void A_different_account_is_refused_and_nothing_is_written()
    {
        var world = new World();
        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var handler = Handler(journal, world.Adapter(sameUser: false), []);

        Assert.Equal(WireDisposition.Refused, handler.PlanBatch(Body("plan-other"), TestContext.Current.CancellationToken).Entries[0].Disposition);
        Assert.Empty(world.Values);
        Assert.Equal(0, world.Opened);
    }

    [Fact]
    public void Declining_protected_consent_writes_nothing_and_the_next_approved_request_still_works()
    {
        var world = new World();
        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var declined = Handler(journal, world.Adapter(), [], approve: false);

        var plan = declined.PlanBatch(Body("plan-no"), TestContext.Current.CancellationToken).Entries[0];
        var denied = Assert.Throws<RequestRejectedException>(() => declined.ApplyBatch(Body("apply-no", digest: plan.Digest), TestContext.Current.CancellationToken));
        Assert.Equal(ErrorCode.ConsentDenied, denied.Code);
        Assert.Empty(world.Values);
        Assert.Equal(world.Opened, world.Released);

        var (_, ok) = Run(Handler(journal, world.Adapter(), []), "yes");
        Assert.Equal(WireDisposition.Executed, ok.Disposition);
        Assert.Equal("GpuPreference=2;", world.Values[Game]);
    }

    [Fact]
    public void A_choice_for_an_ordinary_entry_or_no_choice_for_a_template_is_rejected_before_any_open()
    {
        var world = new World();
        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var ct = TestContext.Current.CancellationToken;

        var ordinary = Handler(journal, world.Adapter(), [], entry: TemplateEntry("plain-entry", template: false));
        Assert.Throws<RequestRejectedException>(() => ordinary.PlanBatch(Body("plan-1", entry: "plain-entry"), ct));

        var template = Handler(journal, world.Adapter(), []);
        var withoutChoice = new ApplyBatchBody { BatchId = "plan-2", EntryIds = [Template], ApprovedEntryIds = [Template], Parameters = [] };
        Assert.Equal(ErrorCode.UnknownTarget, Assert.Throws<RequestRejectedException>(() => template.PlanBatch(withoutChoice, ct)).Code);
        Assert.Equal(0, world.Opened);
        Assert.Empty(world.Values);
    }

    [Fact]
    public void Undo_after_an_external_edit_keeps_the_edit_and_the_exe_can_be_gone()
    {
        var world = new World();
        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var handler = Handler(journal, world.Adapter(), []);
        var (_, applied) = Run(handler, "edit");
        Assert.Equal(WireDisposition.Executed, applied.Disposition);

        world.Values[Game] = "GpuPreference=1;"; // the user changed it in Windows Settings afterwards
        world.Openable = false;                   // and the game was uninstalled
        var reply = handler.UndoChange(new UndoChangeBody { ChangeId = applied.Changes[0].ChangeId!, RestoreAnyway = false }, TestContext.Current.CancellationToken);

        Assert.Equal("GpuPreference=1;", world.Values[Game]);
        Assert.Equal(WireUndoVerdict.Conflict, reply.Verdict);
        Assert.False(reply.WorldChanged);
    }

    // ---- the final compare uses the approved read, not a newer one. (A registry read before a write only narrows the race; Windows has no compare-and-swap.)

    private static MutationPrecondition Expect(WindowsSystemAdapter adapter, SetPerAppGpuPreference op) => MutationPrecondition.Expecting(adapter.Detect(op));

    [Fact]
    public void An_edit_after_the_approved_read_and_before_the_store_compare_is_not_adopted_on_Apply()
    {
        var world = new World();
        world.Values[Game] = "GpuPreference=1;";
        var reads = 0;
        var armed = false;
        var adapter = new WindowsSystemAdapter(callerIsEngineUser: true, gpuApps: world.Resolver(),
            perAppGpu: new WindowsPerAppGpuPreferenceStore(true, p =>
            {
                var current = world.Values.GetValueOrDefault(p);
                if (armed && ++reads == 1) world.Values[p] = "GpuPreference=0;";   // Windows or the user edits right after the checked read
                return current;
            }, (p, v) => world.Values[p] = v, p => world.Values.Remove(p)));
        var id = adapter.BindSelectedGame(Game)!.TargetId;
        var op = new SetPerAppGpuPreference { App = new EngineTargetId(id), Preference = GpuPreferenceMode.HighPerformance };
        var approved = Expect(adapter, op);   // the approved baseline
        armed = true;

        var result = adapter.Apply(op, approved);

        Assert.Equal(AdapterOutcome.PreconditionFailed, result.Outcome);
        Assert.Equal("GpuPreference=0;", world.Values[Game]);   // the intervening edit survives; the approved plan was not applied over it
    }

    [Fact]
    public void An_edit_after_the_approved_read_is_not_overwritten_by_Undo()
    {
        var world = new World();
        world.Values[Game] = "GpuPreference=1;";
        var adapter = world.Adapter();
        var id = adapter.BindSelectedGame(Game)!.TargetId;
        var op = new SetPerAppGpuPreference { App = new EngineTargetId(id), Preference = GpuPreferenceMode.HighPerformance };
        var original = adapter.Detect(op);
        Assert.Equal(AdapterOutcome.Ok, adapter.Apply(op, MutationPrecondition.Expecting(original)).Outcome);
        var applied = adapter.Detect(op);

        var reads = 0;
        var racing = new WindowsSystemAdapter(callerIsEngineUser: true, gpuApps: world.Resolver(),
            perAppGpu: new WindowsPerAppGpuPreferenceStore(true, p =>
            {
                var current = world.Values.GetValueOrDefault(p);
                if (++reads == 1) world.Values[p] = "GpuPreference=2;AutoHDREnable=1;";
                return current;
            }, (p, v) => world.Values[p] = v, p => world.Values.Remove(p)));
        _ = racing.BindSelectedGame(Game);

        var result = racing.Undo(op, original, MutationPrecondition.Expecting(applied));

        Assert.Equal(AdapterOutcome.PreconditionFailed, result.Outcome);
        Assert.Equal("GpuPreference=2;AutoHDREnable=1;", world.Values[Game]);
    }

    [Fact]
    public void A_second_stored_name_with_the_same_digest_fails_closed_instead_of_picking_the_first()
    {
        var world = new World();
        world.Values[Game] = "GpuPreference=1;";
        var binder = world.Adapter();
        var id = binder.BindSelectedGame(Game)!.TargetId;
        binder.ReleaseSelections();   // the in-request handle is gone, as on a later Undo

        // Registry value names are case-insensitive, so two spellings of one path can never both exist; any second name with this digest is not the recorded path.
        var names = new List<string> { Game, Game.ToLowerInvariant() };
        var resolver = new GpuAppResolver(preferenceNames: () => names);
        Assert.Throws<AmbiguousGpuTargetException>(() => _ = resolver.PathOf(id));

        var ambiguous = new WindowsSystemAdapter(callerIsEngineUser: true, gpuApps: resolver,
            perAppGpu: new WindowsPerAppGpuPreferenceStore(true, p => world.Values.GetValueOrDefault(p), (p, v) => world.Values[p] = v, p => world.Values.Remove(p)));
        var op = new SetPerAppGpuPreference { App = new EngineTargetId(id), Preference = GpuPreferenceMode.SystemDefault };
        var original = new StateSnapshot(OperationKind.SetPerAppGpuPreference, id, Vocabulary.GpuPreferenceExact(GpuPreferenceMode.PowerSaving, "GpuPreference=1;"), "policy:none");
        var before = world.Values[Game];

        var result = ambiguous.Undo(op, original, MutationPrecondition.Expecting(original));

        Assert.Equal(AdapterOutcome.Failed, result.Outcome);
        Assert.Equal(before, world.Values[Game]);
    }

    private static void Sql(AdminDataDirectory directory, string statement)
    {
        using var db = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={directory.GetFilePath("journal.db")};Pooling=False");
        db.Open();
        using var command = db.CreateCommand();
        command.CommandText = statement;
        command.ExecuteNonQuery();
    }

    [Fact]
    public void The_journal_records_the_exact_stored_name_so_a_later_Undo_does_not_depend_on_a_short_hash()
    {
        var world = new World();
        world.Values[Game] = "GpuPreference=1;";
        using var data = new TempData();
        string changeId;
        using (var journal = ChangeJournal.Open(data.Admin))
        {
            var (_, applied) = Run(Handler(journal, world.Adapter(), []), "one");
            changeId = applied.Changes[0].ChangeId!;
            var row = journal.Get(changeId)!;
            Assert.Equal(Game, row.TargetName);
            Assert.Equal(ChangeJournal.CurrentDecoderVersion, row.DecoderVersion);
        }

        // A later session in which a second stored name shares the digest: the legacy lookup would have to give up.
        var names = new List<string> { Game.ToLowerInvariant(), Game };
        var later = new WindowsSystemAdapter(callerIsEngineUser: true, gpuApps: new GpuAppResolver(preferenceNames: () => names),
            perAppGpu: new WindowsPerAppGpuPreferenceStore(true, p => world.Values.GetValueOrDefault(p), (p, v) => world.Values[p] = v, p => world.Values.Remove(p)));
        using var reopened = ChangeJournal.Open(data.Admin);
        Handler(reopened, later, []).UndoChange(new UndoChangeBody { ChangeId = changeId, RestoreAnyway = false }, TestContext.Current.CancellationToken);

        Assert.Equal("GpuPreference=1;", world.Values[Game]);
        Assert.Equal(ChangeState.Reverted, reopened.Get(changeId)!.State);
    }

    [Theory]
    [InlineData(@"UPDATE change_targets SET value_name='C:\Games\other.exe'")]
    [InlineData("DELETE FROM change_targets")]
    public void A_changed_or_removed_target_record_is_tampering_not_a_fallback(string statement)
    {
        var world = new World();
        using var data = new TempData();
        using (var journal = ChangeJournal.Open(data.Admin)) Run(Handler(journal, world.Adapter(), []), "one");
        Sql(data.Admin, statement);

        using var reopened = ChangeJournal.Open(data.Admin);
        Assert.Throws<JournalTamperedException>(reopened.EnsureIntact);
    }

    [Fact]
    public void A_journal_written_by_the_previous_decoder_opens_unchanged_and_undoes_exactly()
    {
        using var data = new TempData();
        // Written by the build before target records existed (decoder 2): one chosen game set from "GpuPreference=1;" to high performance.
        File.Copy(Path.Combine(AppContext.BaseDirectory, "Fixtures", "journal-v2-selected-game.db"), data.Admin.GetFilePath("journal.db"));
        var world = new World();
        world.Values[Game] = "GpuPreference=2;";

        using var journal = ChangeJournal.Open(data.Admin);
        journal.EnsureIntact();
        var row = Assert.Single(journal.Changes(), r => r.State == ChangeState.Verified);
        Assert.Null(row.TargetName);
        Assert.Equal(2, row.DecoderVersion);

        Handler(journal, world.Adapter(account: "S-1-5-21-1000000000-2000000000-3000000000-1001"), []).UndoChange(new UndoChangeBody { ChangeId = row.ChangeId, RestoreAnyway = false }, TestContext.Current.CancellationToken);

        Assert.Equal("GpuPreference=1;", world.Values[Game]);
        Assert.Equal(ChangeState.Reverted, journal.Get(row.ChangeId)!.State);
    }

    [Theory]
    [InlineData(@"C:\Games\game.exe", true)]
    [InlineData(@"c:\Program Files\Lab Game\game.exe", true)]
    [InlineData(@"C:\PROGRA~1\Lab\game.exe", true)] // the shape is fine; the opened handle's final path then differs and the host refuses it
    [InlineData(@"\\server\share\game.exe", false)]
    [InlineData(@"\\?\C:\Games\game.exe", false)]
    [InlineData(@"C:\Games\game.exe:stream", false)]
    [InlineData(@"C:\Games\game.exe.", false)]
    [InlineData(@"C:\Games\ game.exe", false)]
    [InlineData(@"C:\Games\..\game.exe", false)]
    [InlineData(@"C:\Games\\game.exe", false)]
    [InlineData(@"C:\Games\game.bat", false)]
    [InlineData(@"C:game.exe", false)]
    [InlineData("C:\\Games\\game\u202Ee.exe", false)]
    [InlineData("C:\\Games\\ga\0me.exe", false)]
    [InlineData(@"C:\Games\gam*.exe", false)]
    public void Path_shapes_are_checked_before_the_host_opens_anything(string path, bool wellFormed) =>
        Assert.Equal(wellFormed, GpuExecutablePath.IsWellFormed(path));

    private sealed class Gate(Func<AuthorizedPlanV1, ProtectedConsentReceipt> ask) : IProtectedConsentGate
    {
        public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct = default) => ask(plan);
    }

    private sealed class PassPreflight : IPreflight
    {
        public PreflightResult Check(PreflightRequest request) => new(true, true, true, true, []);
    }

    private sealed class TempData : IDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("revifox-game-");
        public AdminDataDirectory Admin => new(_dir.FullName, enforceAdminAcl: false);
        public void Dispose() { try { _dir.Delete(recursive: true); } catch (IOException) { } }
    }
}

/// <summary>The real opener, on real files: only one plain local file passes, and while it is held nobody can write to it.</summary>
public sealed class SelectedGameOpenerTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("revifox-open-");

    public void Dispose()
    {
        try { var link = Path.Combine(_dir.FullName, "link"); if (Directory.Exists(link)) Directory.Delete(link); _dir.Delete(recursive: true); }
        catch (IOException) { }
    }

    private string Exe(string name = "game.exe", string content = "MZ-not-really-a-program")
    {
        var path = Path.Combine(_dir.FullName, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void A_plain_local_exe_opens_with_its_hash_unsigned_and_is_protected_from_writers_until_released()
    {
        var path = Exe();
        var first = SelectedGameExecutableOpener.Open(path);
        Assert.NotNull(first);
        using var holdFirst = first!.Held;
        var chosen = SelectedGameExecutableOpener.Open(path);
        Assert.NotNull(chosen); // a second reader is fine
        chosen!.Held.Dispose();
        Assert.Equal("", chosen.Identity.Publisher);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path))), chosen.Identity.Sha256);
        Assert.Throws<IOException>(() => File.WriteAllText(path, "changed while held"));
    }

    [Fact]
    public void A_short_name_a_junction_a_missing_file_a_windows_file_and_a_protected_name_are_refused()
    {
        var path = Exe();
        Assert.Null(SelectedGameExecutableOpener.Open(Path.Combine(_dir.FullName, "missing.exe")));

        var link = Path.Combine(_dir.FullName, "link");
        Directory.CreateDirectory(Path.Combine(_dir.FullName, "real"));
        File.WriteAllText(Path.Combine(_dir.FullName, "real", "game.exe"), "x");
        using (var mk = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{Path.Combine(_dir.FullName, "real")}\"") { CreateNoWindow = true, UseShellExecute = false })!)
            mk.WaitForExit();
        Assert.True(Directory.Exists(link));
        Assert.Null(SelectedGameExecutableOpener.Open(Path.Combine(link, "game.exe")));

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Assert.Null(SelectedGameExecutableOpener.Open(Path.Combine(windows, "notepad.exe")));
        Assert.Null(SelectedGameExecutableOpener.Open(Path.Combine(windows, "System32", "cmd.exe")));

        // The 8.3 form of a long-named file is a different spelling of the same file: the final path read from the handle will not match it.
        var longName = Exe("a game with a long name.exe");
        var buffer = new System.Text.StringBuilder(260);
        if (GetShortPathName(longName, buffer, 260) > 0 && !string.Equals(buffer.ToString(), longName, StringComparison.OrdinalIgnoreCase))
            Assert.Null(SelectedGameExecutableOpener.Open(buffer.ToString()));
        Assert.NotNull(path);
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern uint GetShortPathName(string longPath, System.Text.StringBuilder shortPath, uint size);
}
