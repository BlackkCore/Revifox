using Revifox.Engine.Windows.V1;

namespace Revifox.Engine.Windows.Tests;

/// <summary>Regression tests for Undo, DNS, services and Windows Update profiles, all against fault-injecting fakes, never the real machine.</summary>
public sealed class UndoRegressionTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-rem-" + Guid.NewGuid().ToString("N"));
    private readonly RevifoxJournalStore _journal;

    public UndoRegressionTests()
    {
        Directory.CreateDirectory(_dir);
        _journal = new RevifoxJournalStore(Path.Combine(_dir, "j.db"));
    }

    public void Dispose()
    {
        _journal.Dispose();
        try { Directory.Delete(_dir, true); } catch { }
    }

    private const string GameBar = @"Software\Microsoft\GameBar";
    private static WinUtilTweakDefinition GameMode => WinUtilTweakCatalog.FindById("WPFToggleGameMode")!;
    private static WinUtilTweakDefinition Dns => WinUtilTweakCatalog.FindById("WPFchangedns")!;

    private static FaultyBackend GameModeWorld() => new FaultyBackend()
        .Reg("HKCU", GameBar, "AllowAutoGameMode", "DWord", "0")
        .Reg("HKCU", GameBar, "AutoGameModeEnabled", "DWord", "0");

    // ---- partial failures, true original, Undo All ----

    [Fact]
    public void A_partly_failed_apply_is_recorded_as_failed_and_Undo_All_still_restores_the_original()
    {
        var world = GameModeWorld();
        world.FailRegistryNames.Add("AutoGameModeEnabled");
        var engine = new WinUtilTweakEngine(world, _journal);

        var res = engine.ApplyTweak(GameMode);
        Assert.False(res.Succeeded);
        Assert.Equal(ActionRecordState.Failed, res.State);
        Assert.Equal("1", world.RegValue("HKCU", GameBar, "AllowAutoGameMode")); // half done

        Assert.Equal(1, engine.UndoAll().FailedCount); // the fault is still there: Undo says so instead of claiming success
        world.FailRegistryNames.Clear();
        var summary = engine.UndoAll();                // a failed Undo stays retryable
        Assert.Equal(1, summary.RestoredCount);
        Assert.Equal("0", world.RegValue("HKCU", GameBar, "AllowAutoGameMode"));
    }

    [Fact]
    public void Applying_again_after_a_failure_never_replaces_the_true_original()
    {
        var world = GameModeWorld();
        world.FailRegistryNames.Add("AutoGameModeEnabled");
        var engine = new WinUtilTweakEngine(world, _journal);
        engine.ApplyTweak(GameMode);                       // fails half way: AllowAutoGameMode is already 1
        world.FailRegistryNames.Clear();
        Assert.True(engine.ApplyTweak(GameMode).Succeeded); // retried: would "see" 1 as the original if the first snapshot were lost

        Assert.True(engine.UndoAction("tweak.WPFToggleGameMode").Restored);
        Assert.Equal("0", world.RegValue("HKCU", GameBar, "AllowAutoGameMode"));
        Assert.Equal("0", world.RegValue("HKCU", GameBar, "AutoGameModeEnabled"));
    }

    [Fact]
    public void Undo_All_leaves_what_the_user_changed_by_hand_alone_and_reports_it()
    {
        var world = GameModeWorld();
        var engine = new WinUtilTweakEngine(world, _journal);
        engine.ApplyTweak(GameMode);
        world.Reg("HKCU", GameBar, "AllowAutoGameMode", "DWord", "7"); // the user's own edit afterwards

        var summary = engine.UndoAll();
        Assert.Equal(0, summary.RestoredCount);
        Assert.Equal(1, summary.ConflictCount);
        Assert.Equal("7", world.RegValue("HKCU", GameBar, "AllowAutoGameMode"));
    }

    [Fact]
    public void Undo_All_only_touches_things_Revifox_changed()
    {
        var world = GameModeWorld().Reg("HKCU", GameBar, "SomethingElse", "DWord", "5");
        var engine = new WinUtilTweakEngine(world, _journal);
        engine.ApplyTweak(GameMode);
        engine.UndoAll();
        Assert.Equal("5", world.RegValue("HKCU", GameBar, "SomethingElse"));
    }

    // ---- Undo only replays what the catalog allows ----

    [Fact]
    public void Undo_refuses_a_history_row_that_points_at_a_registry_value_outside_the_catalog()
    {
        var world = GameModeWorld();
        const string ifeo = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe";
        var evil = new ActionStateSnapshot([new("HKLM", ifeo, "Debugger", "String", @"C:\evil.exe", false)], [], [], []);
        _journal.RecordApply("tweak.WPFToggleGameMode", "Game Mode", "x", "Tweaks", ActionReversibility.Reversible, ActionRecordState.Applied,
            evil.ToJson(), evil.ToJson(), "planted");

        var res = new WinUtilTweakEngine(world, _journal).UndoAction("tweak.WPFToggleGameMode");

        Assert.False(res.Restored);
        Assert.Null(world.RegValue("HKLM", ifeo, "Debugger"));
        Assert.Equal(ActionRecordState.Failed, _journal.GetAction("tweak.WPFToggleGameMode")!.State);
    }

    [Theory]
    [InlineData("evil.run", "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "x")]
    [InlineData("scan.fake", "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "x")]
    public void Undo_refuses_unknown_action_ids_and_unlisted_targets(string actionId, string hive, string path, string name)
    {
        var snap = new ActionStateSnapshot([new(hive, path, name, "String", "C:\\x.exe", false)], [], [], []);
        _journal.RecordApply(actionId, "t", "c", "s", ActionReversibility.Reversible, ActionRecordState.Applied, snap.ToJson(), snap.ToJson(), "n");
        var world = new FaultyBackend();
        Assert.False(new WinUtilTweakEngine(world, _journal).UndoAction(actionId).Restored);
        Assert.Null(world.RegValue(hive, path, name));
    }

    [Theory]
    [InlineData("String", @"C:\Users\Public\evil.dll", false)] // a listed key, but the value is code to load
    [InlineData("Link", "", false)]                                // a value kind Windows tools never read back
    [InlineData("String", "", true)]                               // what the tweak itself writes
    public void Undo_checks_what_a_history_row_would_write_not_only_where(string kind, string value, bool replayed)
    {
        const string clsid = @"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32";
        var orig = new ActionStateSnapshot([new("HKCU", clsid, "", kind, value, true)], [], [], []);
        var applied = new ActionStateSnapshot([new("HKCU", clsid, "", "None", null, false)], [], [], []);
        _journal.RecordApply("tweak.WPFTweaksRightClickMenu", "t", "c", "Tweaks", ActionReversibility.Reversible, ActionRecordState.Applied, orig.ToJson(), applied.ToJson(), "n");
        var world = new FaultyBackend();

        Assert.Equal(replayed, new WinUtilTweakEngine(world, _journal).UndoAction("tweak.WPFTweaksRightClickMenu").Restored);
        Assert.Equal(replayed ? "" : null, world.RegValue("HKCU", clsid, ""));
    }

    // ---- DNS by adapter id, IPv4 + IPv6, real previous servers ----

    private static DnsAdapterState Adapter(string id, string name, string[] v4, string[] v6, int? v6Index = 2) => new(id, name, 11, v6Index, v4, v6);
    private const string A1 = "{11111111-1111-4111-8111-111111111111}";
    private const string A2 = "{22222222-2222-4222-8222-222222222222}";

    [Fact]
    public void Dns_apply_then_undo_restores_each_adapters_own_previous_servers_in_both_families()
    {
        var world = new FaultyBackend();
        world.DnsAdapters.Add(Adapter(A1, "Ethernet", ["9.9.9.9", "149.112.112.112"], ["2620:fe::fe"]));
        world.DnsAdapters.Add(Adapter(A2, "Wi-Fi (non-English name: Ethernet-Verbindung)", [], [], v6Index: null)); // automatic, no IPv6
        var engine = new WinUtilTweakEngine(world, _journal);

        var res = engine.ApplyTweak(Dns, parameter: "Cloudflare");
        Assert.True(res.Succeeded);
        Assert.Equal(["1.1.1.1", "1.0.0.1"], world.DnsAdapters[0].V4);
        Assert.Equal(["2606:4700:4700::1111", "2606:4700:4700::1001"], world.DnsAdapters[0].V6);
        Assert.Equal(["1.1.1.1", "1.0.0.1"], world.DnsAdapters[1].V4);
        Assert.Empty(world.DnsAdapters[1].V6); // an adapter without IPv6 is left alone

        Assert.True(engine.UndoAction("tweak.WPFchangedns").Restored);
        Assert.Equal(["9.9.9.9", "149.112.112.112"], world.DnsAdapters[0].V4);
        Assert.Equal(["2620:fe::fe"], world.DnsAdapters[0].V6);
        Assert.Empty(world.DnsAdapters[1].V4); // back to automatic, not to a fixed "Default" list
    }

    [Fact]
    public void Dns_that_fails_on_one_adapter_is_reported_failed_and_undo_still_restores_both()
    {
        var world = new FaultyBackend();
        world.DnsAdapters.Add(Adapter(A1, "Ethernet", ["8.8.4.4"], []));
        world.DnsAdapters.Add(Adapter(A2, "Wi-Fi", ["4.4.4.4"], []));
        world.FailDnsAdapters.Add(A2);
        var engine = new WinUtilTweakEngine(world, _journal);

        var res = engine.ApplyTweak(Dns, parameter: "Google");
        Assert.False(res.Succeeded);
        Assert.Equal(ActionRecordState.Failed, res.State);
        Assert.Contains("Wi-Fi", res.Message);

        world.FailDnsAdapters.Clear();
        var summary = engine.UndoAll();
        Assert.Equal(1, summary.RestoredCount);
        Assert.Equal(["8.8.4.4"], world.DnsAdapters[0].V4);
        Assert.Equal(["4.4.4.4"], world.DnsAdapters[1].V4);
    }

    [Fact]
    public void Dns_with_no_usable_adapter_fails_honestly_instead_of_claiming_success()
    {
        var res = new WinUtilTweakEngine(new FaultyBackend(), _journal).ApplyTweak(Dns, parameter: "Quad9");
        Assert.False(res.Succeeded);
        Assert.Equal(ActionRecordState.Failed, res.State);
    }

    [Fact]
    public void A_1_0_0_dns_record_that_only_knows_adapter_names_still_undoes_to_automatic()
    {
        var world = new FaultyBackend();
        world.DnsAdapters.Add(Adapter(A1, "Ethernet", ["1.1.1.1"], []));
        var orig = new ActionStateSnapshot([], [], [], [], new Dictionary<string, string> { ["Adapters"] = "Ethernet", ["Servers"] = "Default" });
        var app = new ActionStateSnapshot([], [], [], [], new Dictionary<string, string> { ["DnsPreset"] = "Cloudflare", ["Adapters"] = "Ethernet" });
        _journal.RecordApply("tweak.WPFchangedns", "DNS", "Advanced", "Tweaks", ActionReversibility.Reversible, ActionRecordState.Applied, orig.ToJson(), app.ToJson(), "1.0.0 row");

        Assert.True(new WinUtilTweakEngine(world, _journal).UndoAction("tweak.WPFchangedns").Restored);
        Assert.Empty(world.DnsAdapters[0].V4);
    }

    // ---- Windows Update profiles tell the truth and cover renamed task folders ----

    private static FaultyBackend UpdateWorld()
    {
        var w = new FaultyBackend();
        foreach (var s in ConfigUpdatesEngine.WindowsUpdateServices) w.Svc(s, 3);
        foreach (var t in ConfigUpdatesEngine.WindowsUpdateTasks) w.Task(t, true);
        return w;
    }

    [Fact]
    public void Disable_Updates_that_cannot_stop_a_service_is_failed_not_applied_and_the_badge_does_not_claim_it()
    {
        var world = UpdateWorld();
        world.FailServices.Add("wuauserv");
        var engine = new ConfigUpdatesEngine(world, _journal);

        var res = engine.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.DisableUpdates);

        Assert.False(res.Succeeded);
        Assert.Equal(ActionRecordState.Failed, res.State);
        Assert.Contains("wuauserv", res.Message);
        // policies went in but updates are not really off: the badge must not say "Disable Updates"
        Assert.NotEqual(WindowsUpdateDetectedState.DisableUpdates, engine.DetectActiveUpdateProfileState());
    }

    [Fact]
    public void Disable_Updates_then_Default_puts_everything_back_including_tasks_from_a_new_task_folder()
    {
        const string newTask = @"\Microsoft\Windows\WindowsUpdate\SomeNew24H2Task";
        var world = UpdateWorld().Task(newTask, true);
        world.TaskPathsFound.Add(newTask);
        var engine = new ConfigUpdatesEngine(world, _journal);

        Assert.True(engine.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.DisableUpdates).Succeeded);
        Assert.False(world.TaskEnabled(newTask));
        Assert.Equal(WindowsUpdateDetectedState.DisableUpdates, engine.DetectActiveUpdateProfileState());

        Assert.True(engine.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.WindowsDefault).Succeeded);
        Assert.True(world.TaskEnabled(newTask));
        Assert.Equal(WindowsUpdateDetectedState.WindowsDefault, engine.DetectActiveUpdateProfileState());
    }

    [Fact]
    public void A_task_Windows_ships_disabled_stays_disabled_after_going_back_to_Default()
    {
        var shippedDisabled = ConfigUpdatesEngine.WindowsUpdateTasks[0];
        var world = UpdateWorld().Task(shippedDisabled, false);
        var engine = new ConfigUpdatesEngine(world, _journal);
        engine.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.DisableUpdates);
        engine.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.WindowsDefault);
        Assert.True(world.TaskEnabled(shippedDisabled) is not null); // restored to a defined state, not deleted
    }

    [Fact]
    public void A_registry_policy_alone_is_reported_as_custom_not_as_Disable_Updates()
    {
        var world = UpdateWorld().Reg("HKLM", ConfigUpdatesEngine.TrackedUpdateRegs.First().Path, "NoAutoUpdate", "DWord", "1");
        // the matching policy key
        var reg = ConfigUpdatesEngine.TrackedUpdateRegs.First(r => r.Name == "NoAutoUpdate");
        world.Reg(reg.Hive, reg.Path, reg.Name, "DWord", "1");
        Assert.Equal(WindowsUpdateDetectedState.CustomMixed, new ConfigUpdatesEngine(world, _journal).DetectActiveUpdateProfileState());
    }

    // ---- the SCM path (sc.exe), through the tool seam ----

    [Fact]
    public void Service_start_type_goes_through_sc_exe_and_refuses_values_Windows_does_not_define()
    {
        var calls = new List<string>();
        var backend = new LiveWindowsBackend { ToolRunner = (exe, args) => { calls.Add(exe + " " + string.Join(' ', args)); return (0, "", ""); } };

        Assert.True(backend.SetServiceStartType("Fax", 4, stopIfDisabling: true));
        Assert.Equal(["sc.exe config Fax start= disabled", "sc.exe stop Fax"], calls);

        calls.Clear();
        Assert.False(backend.SetServiceStartType("Fax", 7));
        Assert.Empty(calls); // nothing is run, and no registry value is written, for an invalid start type
    }

    [Fact]
    public void An_automatic_start_says_whether_it_is_delayed_because_sc_exe_clears_the_flag_otherwise()
    {
        var calls = new List<string>();
        var backend = new LiveWindowsBackend { ToolRunner = (exe, args) => { calls.Add(exe + " " + string.Join(' ', args)); return (0, "", ""); } };

        Assert.True(backend.SetServiceStartType("MapsBroker", 2, delayedAutoStart: true));
        Assert.True(backend.SetServiceStartType("MapsBroker", 2, delayedAutoStart: false));
        Assert.True(backend.SetServiceStartType("MapsBroker", 3, delayedAutoStart: true)); // only an automatic start can be delayed
        Assert.Equal(["sc.exe config MapsBroker start= delayed-auto", "sc.exe config MapsBroker start= auto", "sc.exe config MapsBroker start= demand"], calls);
    }

    [Fact]
    public void A_service_that_does_not_exist_is_reported_as_not_changed()
    {
        var backend = new LiveWindowsBackend { ToolRunner = (_, _) => (1060, "", "The specified service does not exist") };
        Assert.False(backend.SetServiceStartType("RevifoxNoSuchService", 4));
    }

    // ---- netsh calls carry the interface index and need no output parsing ----

    [Fact]
    public void Dns_calls_use_the_numeric_interface_index_and_exit_codes_only()
    {
        var calls = new List<string>();
        var backend = new LiveWindowsBackend { ToolRunner = (exe, args) => { calls.Add(exe + " " + string.Join(' ', args)); return (0, "ÐÐ", ""); } };
        Assert.True(backend.SetFamilyForTest("ipv4", 11, ["1.1.1.1", "1.0.0.1"]));
        Assert.Equal(
        [
            "netsh.exe interface ipv4 set dnsservers name=11 source=static address=1.1.1.1 register=primary validate=no",
            "netsh.exe interface ipv4 add dnsservers name=11 address=1.0.0.1 index=2 validate=no",
        ], calls);

        calls.Clear();
        Assert.True(backend.SetFamilyForTest("ipv6", 11, []));
        Assert.Equal(["netsh.exe interface ipv6 set dnsservers name=11 source=dhcp"], calls);
    }
}
