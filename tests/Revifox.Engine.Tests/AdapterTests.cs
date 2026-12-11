using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

public class OperationInfoTests
{
    public static TheoryData<int> Indexes => [0, 1, 2, 3, 4, 5, 6];

    [Theory]
    [MemberData(nameof(Indexes))]
    public void Every_operation_kind_round_trips_through_the_codec_and_the_closed_dispatch(int i)
    {
        var op = Ops.AllKinds().ElementAt(i);
        var text = OperationCodec.Encode(op);
        Assert.Equal(op, OperationCodec.Decode(text));
        Assert.Equal((OperationKind)i, OperationInfo.KindOf(op));
        Assert.StartsWith(OperationInfo.KindOf(op).ToString() + "|", text, StringComparison.Ordinal);
        Assert.Equal(OperationInfo.ExpectedValue(op), OperationInfo.TargetSnapshot(op).Value);
        Assert.Null(OperationInfo.Validate(op));
    }

    [Fact]
    public void The_dispatch_rejects_null_where_a_default_arm_would_hide_a_missing_case()
    {
        Assert.Throws<ArgumentException>(() => OperationInfo.KindOf(null!));
        Assert.Throws<ArgumentException>(() => OperationInfo.TargetOf(null!));
        Assert.Throws<ArgumentException>(() => OperationInfo.ExpectedValue(null!));
        Assert.Throws<ArgumentException>(() => OperationCodec.Encode(null!));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Nope|x")]
    [InlineData("SetServiceStartType|foo")]
    [InlineData("SetServiceStartType|foo|disabled")]          // case-folded enum
    [InlineData("SetServiceStartType|foo|1")]                 // integer enum
    [InlineData("SetServiceStartType|foo|Disabled|extra")]
    [InlineData("SetServiceStartType|C:\\evil|Disabled")]     // a path is not a target id
    [InlineData("SetServiceStartType|a b|Disabled")]
    [InlineData("SetRegistryValue|visual-effects.transparency|01")]  // non-canonical number
    [InlineData("SetRegistryValue|visual-effects.transparency|-1")]
    [InlineData("SetRegistryValue|visual-effects.transparency|+1")]
    [InlineData("CleanRegenerableLocation|C:/Windows")]
    [InlineData("RemoveAppPackage|")]
    public void Decode_is_strict(string text) => Assert.Throws<FormatException>(() => OperationCodec.Decode(text));

    [Theory]
    [InlineData("WinDefend")]
    [InlineData("MpsSvc")]
    public void Plan_time_validation_refuses_protected_security_targets(string service)
    {
        Assert.NotNull(OperationInfo.Validate(Ops.Svc(service)));
        Assert.Throws<ArgumentException>(() => new ChangeRunner(null!, new FakeSystemAdapter()).Run("b", [Ops.Spec(Ops.Svc(service))]));
    }

    [Fact]
    public void Plan_time_validation_enforces_engine_ranges_ids_and_attack_surface()
    {
        Assert.NotNull(OperationInfo.Validate(Ops.Reg("visual-effects.transparency", 5)));          // outside 0..1
        Assert.NotNull(OperationInfo.Validate(Ops.Reg("not.an.engine.setting", 0)));               // not allow-listed
        Assert.NotNull(OperationInfo.Validate(Ops.Power(PowerSettingKey.ProcessorMaxState, PowerSource.Ac, 10)));
        Assert.NotNull(OperationInfo.Validate(Ops.Svc("..\\x")));                                  // malformed id
        Assert.NotNull(OperationInfo.Validate(Ops.Svc("TermService", ServiceStartType.Automatic))); // relaxes an attack-surface service
        Assert.Null(OperationInfo.Validate(Ops.Svc("TermService", ServiceStartType.Disabled)));
        Assert.NotNull(OperationInfo.Validate(new SetServiceStartType { Service = default, StartType = ServiceStartType.Disabled }));
    }
}

public class SnapshotTests
{
    [Fact]
    public void A_snapshot_round_trips_and_compares_by_kind_target_and_value_only()
    {
        var a = new StateSnapshot(OperationKind.SetServiceStartType, "svc", "start:Manual", "image:a1");
        Assert.Equal(a, StateSnapshot.Parse(a.Serialize()));
        var drifted = new StateSnapshot(OperationKind.SetServiceStartType, "svc", "start:Manual", "image:b2");
        Assert.True(a.SameState(drifted)); // fingerprint drift is not a state change
        Assert.NotEqual(a, drifted);
        Assert.False(a.SameState(new StateSnapshot(OperationKind.SetServiceStartType, "svc", "start:Disabled")));
        Assert.False(a.SameState(new StateSnapshot(OperationKind.DisableStartupEntry, "svc", "start:Manual")));
        Assert.False(a.SameState(null));
    }

    [Theory]
    [InlineData("a|b")]
    [InlineData("")]
    [InlineData("line\nbreak")]
    public void Fields_that_would_break_the_wire_form_are_rejected(string bad)
    {
        Assert.Throws<ArgumentException>(() => new StateSnapshot(OperationKind.SetServiceStartType, bad, "v"));
        Assert.Throws<ArgumentException>(() => new StateSnapshot(OperationKind.SetServiceStartType, "t", bad));
        Assert.Throws<ArgumentException>(() => new StateSnapshot(OperationKind.SetServiceStartType, "t", "v", bad));
    }

    [Theory]
    [InlineData("SetServiceStartType|t|v")]
    [InlineData("SetServiceStartType|t|v|f|x")]
    [InlineData("bogus|t|v|f")]
    [InlineData("setservicestarttype|t|v|f")]
    [InlineData("")]
    public void Parse_is_strict(string text) => Assert.Throws<FormatException>(() => StateSnapshot.Parse(text));

    [Fact]
    public void An_undefined_kind_is_rejected() => Assert.Throws<ArgumentException>(() => new StateSnapshot((OperationKind)99, "t", "v"));
}

public class FakeSystemAdapterTests
{
    [Fact]
    public void Detect_reads_every_kind_and_reports_a_missing_target_as_absent()
    {
        var w = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1).SeedService("foo-svc", ServiceStartType.Automatic, "image:q")
            .SeedTask("foo-task", EnabledState.Enabled).SeedStartup("foo-helper", EnabledState.Enabled).SeedPackage("Contoso.Bloat_1a2b", "2.0")
            .SeedLocation(RegenerableLocation.ThumbnailCache, 4096).SeedPower(PowerSettingKey.DisplayTimeoutSeconds, PowerSource.Dc, 300);
        Assert.Equal("dword:1", w.Detect(Ops.Reg()).Value);
        var svc = w.Detect(Ops.Svc());
        Assert.Equal("start:Automatic", svc.Value);
        Assert.Equal("image:q", svc.Fingerprint);
        Assert.Equal("enabled:Enabled", w.Detect(Ops.Task()).Value);
        Assert.Equal("enabled:Enabled", w.Detect(Ops.Startup()).Value);
        Assert.Equal("present:2.0", w.Detect(Ops.Pkg()).Value);
        Assert.Equal("bytes:4096", w.Detect(Ops.Clean()).Value);
        Assert.Equal("dword:300", w.Detect(Ops.Power()).Value);
        Assert.Equal(Vocabulary.Absent, w.Detect(Ops.Svc("missing")).Value);
    }

    [Fact]
    public void Apply_then_Verify_then_Undo_restores_the_given_snapshot_for_reversible_kinds()
    {
        var w = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Automatic).SeedStartup("foo-helper", EnabledState.Enabled);
        foreach (Operation op in new Operation[] { Ops.Svc(), Ops.Startup() })
        {
            var original = w.Detect(op);
            Assert.True(w.Apply(op, MutationPrecondition.Expecting(original)).IsOk);
            Assert.True(w.Verify(op, original).IsOk);
            Assert.NotEqual(original.Value, w.ValueOf(op));
            var applied = w.Detect(op);
            Assert.True(w.Undo(op, original, MutationPrecondition.Expecting(applied)).IsOk);
            Assert.Equal(original.Value, w.ValueOf(op));
            Assert.False(w.Verify(op).IsOk);
        }
    }

    [Fact]
    public void Registry_and_power_values_may_be_created_by_apply_and_removed_by_undoing_to_absent()
    {
        var w = new FakeSystemAdapter();
        var op = Ops.Reg(v: 1);
        var original = w.Detect(op);
        Assert.Equal(Vocabulary.Absent, original.Value);
        Assert.True(w.Apply(op, MutationPrecondition.Expecting(original)).IsOk);
        Assert.Equal("dword:1", w.ValueOf(op));
        var applied = w.Detect(op);
        Assert.True(w.Undo(op, original, MutationPrecondition.Expecting(applied)).IsOk);
        Assert.Equal(Vocabulary.Absent, w.ValueOf(op));
    }

    [Fact]
    public void Removing_a_package_and_cleaning_a_location_apply_but_can_never_be_undone()
    {
        var w = new FakeSystemAdapter().SeedPackage("Contoso.Bloat_1a2b").SeedLocation(RegenerableLocation.ThumbnailCache, 99);
        var pkg = w.Detect(Ops.Pkg());
        var loc = w.Detect(Ops.Clean());
        Assert.True(w.Apply(Ops.Pkg(), MutationPrecondition.Expecting(pkg)).IsOk);
        Assert.True(w.Apply(Ops.Clean(), MutationPrecondition.Expecting(loc)).IsOk);
        Assert.Equal(Vocabulary.Absent, w.ValueOf(Ops.Pkg()));
        Assert.Equal("bytes:0", w.ValueOf(Ops.Clean()));
        Assert.Equal(AdapterOutcome.NotApplicable, w.Undo(Ops.Pkg(), pkg, MutationPrecondition.Expecting(w.Detect(Ops.Pkg()))).Outcome);
        Assert.Equal(AdapterOutcome.NotApplicable, w.Undo(Ops.Clean(), loc, MutationPrecondition.Expecting(w.Detect(Ops.Clean()))).Outcome);
        Assert.Equal(Vocabulary.Absent, w.ValueOf(Ops.Pkg())); // never recreated
    }

    [Fact]
    public void A_vanished_service_task_or_startup_entry_is_NotApplicable_and_never_recreated()
    {
        var w = new FakeSystemAdapter();
        foreach (Operation op in new Operation[] { Ops.Svc(), Ops.Task(), Ops.Startup(), Ops.Pkg(), Ops.Clean() })
        {
            var cur = new StateSnapshot(OperationInfo.KindOf(op), OperationInfo.TargetOf(op), Vocabulary.Absent);
            Assert.Equal(AdapterOutcome.NotApplicable, w.Apply(op, MutationPrecondition.Expecting(cur)).Outcome);
            Assert.Equal(Vocabulary.Absent, w.ValueOf(op));
        }
        var snapshot = new StateSnapshot(OperationKind.SetServiceStartType, "foo-svc", "start:Manual");
        Assert.Equal(AdapterOutcome.NotApplicable, w.Undo(Ops.Svc(), snapshot, MutationPrecondition.Expecting(snapshot)).Outcome);
        Assert.Equal(Vocabulary.Absent, w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void Undo_refuses_a_snapshot_of_another_target()
    {
        var w = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Automatic);
        var cur = w.Detect(Ops.Svc());
        var other = new StateSnapshot(OperationKind.SetServiceStartType, "other-svc", "start:Manual");
        Assert.Equal(AdapterOutcome.Failed, w.Undo(Ops.Svc(), other, MutationPrecondition.Expecting(cur)).Outcome);
        Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void A_fault_hits_exactly_the_Nth_call_of_its_kind_either_throwing_or_returning_Failed()
    {
        var w = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Automatic).FailOn(AdapterCall.Apply, 2, FaultMode.ReturnFailed, "disk on fire");
        var s0 = w.Detect(Ops.Svc());
        Assert.True(w.Apply(Ops.Svc(t: ServiceStartType.Manual), MutationPrecondition.Expecting(s0)).IsOk);
        var s1 = w.Detect(Ops.Svc());
        var r = w.Apply(Ops.Svc(), MutationPrecondition.Expecting(s1));
        Assert.Equal(AdapterOutcome.Failed, r.Outcome);
        Assert.Equal("disk on fire", r.Reason);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc())); // the faulted call did nothing
        Assert.True(w.Apply(Ops.Svc(), MutationPrecondition.Expecting(s1)).IsOk);

        var t = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Automatic).FailOn(AdapterCall.Verify, 1, FaultMode.Throw);
        Assert.Throws<InvalidOperationException>(() => t.Verify(Ops.Svc()));
        Assert.Equal(1, t.CallCount(AdapterCall.Verify));
        t.FailOn(AdapterCall.Detect, 1, FaultMode.Throw);
        Assert.Throws<InvalidOperationException>(() => t.Detect(Ops.Svc()));
    }

    [Fact]
    public void External_changes_are_injected_just_before_the_chosen_call()
    {
        var w = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Automatic)
            .ChangeBefore(AdapterCall.Apply, 1, x => x.Remove(OperationKind.SetServiceStartType, "foo-svc"));
        var cur = w.Detect(Ops.Svc());
        Assert.Equal(AdapterOutcome.NotApplicable, w.Apply(Ops.Svc(), MutationPrecondition.Expecting(cur)).Outcome); // Windows removed it between steps
        w.Put(OperationKind.SetServiceStartType, "foo-svc", "start:Manual");
        Assert.Equal("start:Manual", w.Detect(Ops.Svc()).Value);
    }

    [Fact]
    public void Calls_are_recorded_in_order_and_survive_clearing_injections()
    {
        var w = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Automatic);
        var cur = w.Detect(Ops.Svc());
        w.Apply(Ops.Svc(), MutationPrecondition.Expecting(cur));
        w.Verify(Ops.Svc());
        w.ClearInjections();
        Assert.Equal([AdapterCall.Detect, AdapterCall.Apply, AdapterCall.Verify], w.Calls.Select(c => c.Call));
        Assert.Equal([1, 2, 3], w.Calls.Select(c => c.Sequence));
        Assert.Equal(1, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Automatic", w.Calls[0].Returned!.Value);
    }

    [Fact]
    public void ValueOf_is_a_test_oracle_that_is_not_a_recorded_call()
    {
        var w = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Automatic);
        _ = w.ValueOf(Ops.Svc());
        Assert.Empty(w.Calls);
    }

    [Fact]
    public void Service_fingerprint_survives_apply_so_undo_can_compare_dependencies_later()
    {
        var w = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Automatic, "image:keep");
        var cur = w.Detect(Ops.Svc());
        w.Apply(Ops.Svc(), MutationPrecondition.Expecting(cur));
        Assert.Equal("image:keep", w.Detect(Ops.Svc()).Fingerprint);
    }
}
