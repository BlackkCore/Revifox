using static Revifox.Catalog.Tests.Fx;

namespace Revifox.Catalog.Tests;

/// <summary>Adversarial tests from the M4 Task 1 security review (a malicious contributor trying to pass a harmful entry as Safe).</summary>
public class HardeningTests
{
    private static bool Err(IEnumerable<LintFinding> f, string code) => Has(f, code, LintSeverity.Error);

    // ---- 1. '$' accepted a trailing newline; evasion of duplicate / regression checks ----

    public static TheoryData<string> Tails => new() { "\n", "\r", "\u2028", "\r\n", "\u0085" };

    [Theory]
    [MemberData(nameof(Tails))]
    public void Trailing_line_terminators_fail_every_shape_pattern(string tail)
    {
        Assert.False(Id("wuauserv" + tail).IsValid);
        Assert.True(Err(LintOne(Entry("foo" + tail)), "CAT-ID-FORMAT"));
        Assert.True(Err(CatalogLinter.Lint(ValidCatalog() with { MinEngineVersion = "1.0.0" + tail }), "CAT-MIN-ENGINE-VERSION"));
        var e = Entry();
        Assert.True(Err(LintOne(e with { Compatibility = e.Compatibility with { FeatureVersions = ["11-24H2" + tail, "11-26H2"] } }), "CAT-COMPAT-VERSION-FORMAT"));
        Assert.True(Err(LintOne(e with { TestedOn = [new TestedBuild { FeatureVersion = "11-26H2" + tail, Build = 1 }] }), "CAT-TESTEDON-FORMAT"));
        Assert.True(Err(LintOne(WithOps(e, new DisableStartupEntry { Entry = Id("foo" + tail), State = EnabledState.Disabled })), "CAT-TARGET-ID-FORMAT"));
    }

    [Theory]
    [MemberData(nameof(Tails))]
    public void A_newline_suffixed_id_cannot_evade_duplicate_or_regression_checks(string tail)
    {
        var f = CatalogLinter.Lint(Cat(Entry("foo"), Entry("foo" + tail)));
        Assert.Contains(f, x => x.Code == "CAT-ID-FORMAT" && x.EntryId == "foo" + tail);
        var released = Entry("foo") with { Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.Released }] };
        var weaker = Entry("foo" + tail) with { Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.Draft }] };
        Assert.True(Err(CatalogLinter.Lint(Cat(weaker) with { Version = 9 }, Cat(released) with { Version = 8 }), "CAT-ID-FORMAT"));
    }

    // ---- 2. declared parameters must equal applied parameters ----

    private static CatalogEntry Declared(Operation declared, Operation used) =>
        Entry() with { Tier = Tier.NeedsOk, Reversibility = Reversibility.PartlyReversible, Undo = null, Operations = [declared], Detect = [used], Apply = [used], Verify = [used] };

    private static (Operation Declared, Operation Used)[] ParameterPairs() =>
    [
        (new SetRegistryValue { Setting = Id("game-mode.auto-mode"), Value = 1 }, new SetRegistryValue { Setting = Id("game-mode.auto-mode"), Value = 0 }),
        (Svc("FooHelper", ServiceStartType.Manual), Svc("FooHelper", ServiceStartType.Disabled)),
        (new DisableScheduledTask { Task = Id("foo-task"), State = EnabledState.Enabled }, new DisableScheduledTask { Task = Id("foo-task"), State = EnabledState.Disabled }),
        (Startup(s: EnabledState.Enabled), Startup()),
        (new SetPowerSetting { Setting = PowerSettingKey.SleepTimeoutSeconds, Source = PowerSource.Ac, Value = 600 }, new SetPowerSetting { Setting = PowerSettingKey.SleepTimeoutSeconds, Source = PowerSource.Ac, Value = 60 }),
    ];

    [Fact]
    public void Applying_different_parameters_than_declared_is_an_error_for_every_parameterised_kind()
    {
        foreach (var (declared, used) in ParameterPairs())
            Assert.True(Err(LintOne(Declared(declared, used)), "CAT-STEP-PARAM-MISMATCH"), declared.Kind());
        // undeclared target is a different code
        Assert.True(Err(LintOne(Declared(Startup("foo-a"), Startup("foo-b"))), "CAT-STEP-UNDECLARED"));
        var pkg = Entry() with { Tier = Tier.NeedsOk, Reversibility = Reversibility.NotReversible, Undo = null, Operations = [new RemoveAppPackage { Package = Id("Fake.A_1") }], Apply = [new RemoveAppPackage { Package = Id("Fake.B_1") }] };
        Assert.True(Err(LintOne(pkg), "CAT-STEP-UNDECLARED"));
    }

    [Fact]
    public void Undo_parameters_must_equal_a_declared_operation_too()
    {
        var e = Entry() with { Operations = [Startup()], Undo = [Startup(s: EnabledState.Enabled)] };
        Assert.True(Err(LintOne(e), "CAT-STEP-PARAM-MISMATCH"));
    }

    [Fact]
    public void Detect_and_verify_must_equal_an_apply_operation()
    {
        var e = Entry() with { Operations = [Startup(), Startup(s: EnabledState.Enabled)], Detect = [Startup(s: EnabledState.Enabled)] };
        Assert.True(Err(LintOne(e), "CAT-STEP-INCONSISTENT"));
        Assert.True(Err(LintOne(e with { Detect = [Startup()], Verify = [Startup("another-entry")], Operations = [Startup(), Startup("another-entry"), Startup(s: EnabledState.Enabled)] }), "CAT-STEP-INCONSISTENT"));
        Assert.False(Err(LintOne(Entry()), "CAT-STEP-INCONSISTENT"));
    }

    // ---- 3. undo must be the inverse of apply ----

    [Fact]
    public void Undo_missing_one_apply_target_is_rejected_for_reversible_entries()
    {
        var a = Startup("foo-a"); var b = Startup("foo-b");
        var ua = Startup("foo-a", EnabledState.Enabled); var ub = Startup("foo-b", EnabledState.Enabled);
        var e = Entry() with { Operations = [a, b, ua, ub], Detect = [a, b], Apply = [a, b], Verify = [a, b], Undo = [ua] };
        Assert.True(Err(LintOne(e), "CAT-UNDO-NOT-INVERSE"));
        Assert.False(Err(LintOne(e with { Undo = [ua, ub] }), "CAT-UNDO-NOT-INVERSE"));
        Assert.False(Has(LintOne(e with { Undo = [ua, ub] }), "CAT-UNDO-NOT-INVERSE") || CatalogLinter.HasErrors(LintOne(e with { Undo = [ua, ub] })));
    }

    [Fact]
    public void Undo_identical_to_apply_is_rejected()
    {
        Assert.True(Err(LintOne(Entry() with { Undo = [Startup()] }), "CAT-UNDO-NOT-INVERSE"));
        Assert.True(Err(LintOne(SvcEntry("FooHelper", ServiceStartType.Manual, ServiceStartType.Manual)), "CAT-UNDO-NOT-INVERSE"));
    }

    [Fact]
    public void Undo_touching_something_apply_did_not_change_or_twice_is_rejected()
    {
        var other = Startup("foo-other", EnabledState.Enabled);
        var e = Entry() with { Operations = [Startup(), Startup(s: EnabledState.Enabled), other], Undo = [Startup(s: EnabledState.Enabled), other] };
        Assert.True(Err(LintOne(e), "CAT-UNDO-NOT-INVERSE"));
        var twice = SvcEntry("FooHelper", ServiceStartType.Disabled, ServiceStartType.Manual) with
        {
            Operations = [Svc("FooHelper", ServiceStartType.Disabled), Svc("FooHelper", ServiceStartType.Manual), Svc("FooHelper", ServiceStartType.Automatic)],
            Undo = [Svc("FooHelper", ServiceStartType.Manual), Svc("FooHelper", ServiceStartType.Automatic)],
        };
        Assert.True(Err(LintOne(twice), "CAT-UNDO-NOT-INVERSE"));
    }

    [Fact]
    public void Partly_reversible_undo_may_cover_part_but_must_not_be_identical_or_extra()
    {
        var a = Startup("foo-a"); var b = Startup("foo-b"); var ua = Startup("foo-a", EnabledState.Enabled);
        var partial = Entry() with { Tier = Tier.NeedsOk, Reversibility = Reversibility.PartlyReversible, Operations = [a, b, ua], Detect = [a, b], Apply = [a, b], Verify = [a, b], Undo = [ua] };
        Assert.False(CatalogLinter.HasErrors(LintOne(partial)));
        Assert.True(Err(LintOne(partial with { Undo = [a] }), "CAT-UNDO-NOT-INVERSE"));
    }

    [Fact]
    public void Duplicate_apply_targets_are_rejected_case_insensitively()
    {
        var e = Entry() with
        {
            Operations = [Svc("FooHelper", ServiceStartType.Disabled), Svc("foohelper", ServiceStartType.Manual), Svc("FooHelper", ServiceStartType.Manual), Svc("foohelper", ServiceStartType.Automatic)],
            Detect = [Svc("FooHelper", ServiceStartType.Disabled)], Verify = [Svc("FooHelper", ServiceStartType.Disabled)],
            Apply = [Svc("FooHelper", ServiceStartType.Disabled), Svc("foohelper", ServiceStartType.Manual)],
            Undo = [Svc("FooHelper", ServiceStartType.Manual), Svc("foohelper", ServiceStartType.Automatic)],
            Tier = Tier.NeedsOk,
        };
        Assert.True(Err(LintOne(e), "CAT-APPLY-DUPLICATE-TARGET"));
    }

    [Fact]
    public void Disable_operations_must_disable_in_apply_and_enable_in_undo()
    {
        var enableApply = Entry() with { Operations = [Startup(), Startup(s: EnabledState.Enabled)], Detect = [Startup(s: EnabledState.Enabled)], Apply = [Startup(s: EnabledState.Enabled)], Verify = [Startup(s: EnabledState.Enabled)], Undo = [Startup()] };
        Assert.True(Err(LintOne(enableApply), "CAT-OP-STATE-DIRECTION"));
        var task = (EnabledState s) => new DisableScheduledTask { Task = Id("foo-task"), State = s };
        var taskEnable = Entry() with { Tier = Tier.NeedsOk, Operations = [task(EnabledState.Disabled), task(EnabledState.Enabled)], Detect = [task(EnabledState.Enabled)], Apply = [task(EnabledState.Enabled)], Verify = [task(EnabledState.Enabled)], Undo = [task(EnabledState.Disabled)] };
        Assert.True(Err(LintOne(taskEnable), "CAT-OP-STATE-DIRECTION"));
        Assert.False(Has(LintOne(Entry()), "CAT-OP-STATE-DIRECTION"));
    }

    // ---- 4. enabling / attack surface ----

    [Theory]
    [InlineData("RemoteRegistry")]
    [InlineData("TermService")]
    [InlineData("WinRM")]
    [InlineData("sshd")]
    [InlineData("SSDPSRV")]
    [InlineData("upnphost")]
    [InlineData("Remote-Registry")]
    [InlineData("LanmanServer")]
    public void Turning_on_an_attack_surface_service_is_an_error_at_any_tier(string service)
    {
        foreach (var start in new[] { ServiceStartType.Automatic, ServiceStartType.AutomaticDelayed, ServiceStartType.Manual })
            foreach (var tier in new[] { Tier.Safe, Tier.NeedsOk })
                Assert.True(Err(LintOne(SvcEntry(service, start, ServiceStartType.Disabled, tier)), "CAT-ATTACK-SURFACE-ENABLE"), $"{service} {start} {tier}");
        // hardening it is fine, and undoing the hardening (restoring Manual) is not an apply
        var harden = SvcEntry(service, ServiceStartType.Disabled, ServiceStartType.Manual);
        Assert.False(Has(LintOne(harden), "CAT-ATTACK-SURFACE-ENABLE"));
    }

    [Fact]
    public void Attack_surface_matching_is_normalized_and_short_names_are_whole_id_only()
    {
        Assert.True(TargetPolicy.IsAttackSurface("svc.winrm"));
        Assert.True(TargetPolicy.IsAttackSurface("OpenSSH-Server"));
        Assert.True(TargetPolicy.IsAttackSurface("sshd"));
        Assert.False(TargetPolicy.IsAttackSurface("sshd-helper"));
        Assert.False(TargetPolicy.IsAttackSurface("FooHelper"));
        Assert.All(TargetPolicy.AttackSurfaceServices, r => Assert.Equal(SecurityDenyList.Normalize(r.Token), r.Token));
        Assert.All(TargetPolicy.AttackSurfaceServices.Where(r => r.Token.Length <= 4), r => Assert.True(r.Exact, r.Token));
    }

    [Fact]
    public void Safe_tier_may_not_turn_a_service_on()
    {
        Assert.True(Err(LintOne(SvcEntry("FooHelperService", ServiceStartType.Automatic, ServiceStartType.Disabled, Tier.Safe)), "CAT-TIER-ENABLES"));
        Assert.True(Err(LintOne(SvcEntry("FooHelperService", ServiceStartType.AutomaticDelayed, ServiceStartType.Disabled, Tier.Safe)), "CAT-TIER-ENABLES"));
        Assert.False(Has(LintOne(SvcEntry("FooHelperService", ServiceStartType.Automatic, ServiceStartType.Disabled, Tier.NeedsOk)), "CAT-TIER-ENABLES"));
    }

    // ---- 5. fail closed on Microsoft / unknown / updater targets (M3) ----

    [Theory]
    [InlineData("TrustedInstaller")]
    [InlineData("CryptSvc")]
    [InlineData("RpcSs")]
    [InlineData("Winmgmt")]
    [InlineData("SgrmBroker")]
    [InlineData("KeyIso")]
    [InlineData("SomeUnknownService")]
    [InlineData("gupdate")]
    [InlineData("AdobeARMservice")]
    public void Safe_service_not_on_the_allow_list_is_rejected_even_when_declared_third_party(string service) =>
        Assert.True(Err(LintOne(SvcEntry(service, ServiceStartType.Manual, ServiceStartType.Automatic, Tier.Safe)), "CAT-TIER-NOT-ALLOWLISTED"));

    [Fact]
    public void Safe_scheduled_task_must_be_on_the_allow_list_and_not_microsoft_looking()
    {
        DisableScheduledTask T(string id, EnabledState s) => new() { Task = Id(id), State = s };
        CatalogEntry TaskEntry(string id) => Entry() with { Operations = [T(id, EnabledState.Disabled), T(id, EnabledState.Enabled)], Detect = [T(id, EnabledState.Disabled)], Apply = [T(id, EnabledState.Disabled)], Verify = [T(id, EnabledState.Disabled)], Undo = [T(id, EnabledState.Enabled)] };
        var unknown = LintOne(TaskEntry("foo-nightly-task"));
        Assert.True(Err(unknown, "CAT-TIER-NOT-ALLOWLISTED"));
        var ms = LintOne(TaskEntry("Microsoft.Windows.Maintenance.Foo"));
        Assert.True(Err(ms, "CAT-TIER-MICROSOFT"));
        Assert.True(Err(LintOne(TaskEntry("Wind.ows-helper")), "CAT-TIER-MICROSOFT"));
    }

    [Fact]
    public void Updater_entries_cannot_be_safe_and_updater_services_cannot_be_disabled()
    {
        // M3: updater entries must never be Tier.Safe, and updater services must never be set to Disabled.
        var safeUpdaterStartup = Entry("disable-foo-updater-startup") with
        {
            Title = "Stop Foo Updater at startup",
            Tier = Tier.Safe,
            Operations = [Startup("foo-updater"), Startup("foo-updater", EnabledState.Enabled)],
            Detect = [Startup("foo-updater")],
            Apply = [Startup("foo-updater")],
            Verify = [Startup("foo-updater")],
            Undo = [Startup("foo-updater", EnabledState.Enabled)],
        };
        Assert.True(Err(LintOne(safeUpdaterStartup), "CAT-TIER-UPDATER"));
        Assert.Empty(LintOne(safeUpdaterStartup with { Tier = Tier.NeedsOk }));

        var disabledUpdaterSvc = SvcEntry("AdobeARMservice", ServiceStartType.Disabled, ServiceStartType.Automatic, Tier.NeedsOk) with
        {
            Id = "disable-adobe-arm-service",
            Title = "Set Adobe Acrobat Update Service to Disabled",
        };
        Assert.True(Err(LintOne(disabledUpdaterSvc), "CAT-UPDATER-DISABLED"));
        Assert.Empty(LintOne(SvcEntry("AdobeARMservice", ServiceStartType.Manual, ServiceStartType.Automatic, Tier.NeedsOk) with
        {
            Id = "manual-adobe-arm-service",
            Title = "Set Adobe Acrobat Update Service to Manual",
        }));
    }

    [Theory]
    [InlineData("OneDrive-Microsoft-Sync")]
    [InlineData("Windows.Helper")]
    [InlineData("micro.soft-thing")]
    public void Safe_startup_entry_that_looks_microsoft_or_windows_is_rejected(string id)
    {
        Assert.True(TargetPolicy.LooksMicrosoftOrWindows(id));
        var e = Entry() with { Operations = [Startup(id), Startup(id, EnabledState.Enabled)], Detect = [Startup(id)], Apply = [Startup(id)], Verify = [Startup(id)], Undo = [Startup(id, EnabledState.Enabled)] };
        Assert.True(Err(LintOne(e), "CAT-TIER-MICROSOFT"));
        Assert.False(Has(LintOne(e with { Tier = Tier.NeedsOk }), "CAT-TIER-MICROSOFT"));
    }

    [Fact]
    public void Allow_list_contains_no_security_updaters_and_is_disjoint_from_every_protection_list()
    {
        var all = TargetPolicy.KnownThirdPartySafeServices.Concat(TargetPolicy.KnownThirdPartySafeTasks).ToList();
        Assert.Empty(all); // M3: Google/Adobe updater services & tasks removed from Safe allow-lists.
        foreach (var id in all)
        {
            Assert.True(Id(id).IsValid, id);
            Assert.False(TargetPolicy.LooksMicrosoftOrWindows(id), id);
            Assert.False(SecurityDenyList.TryMatchIdentifier(id, out _), id);
            Assert.False(TargetPolicy.IsAttackSurface(id), id);
            Assert.False(TargetPolicy.HasReservedNamespace(id), id);
            Assert.False(SecurityDenyList.IsProtected(id), id);
        }
    }

    // ---- 6. deny-list bypasses ----

    private static bool Weakens(Operation op) => Err(LintOne(WithOps(Entry(), op)), "CAT-SECURITY-WEAKENING");

    [Theory]
    [InlineData("svc.wuauserv")]
    [InlineData("svc.bfe")]
    [InlineData("svc.sense")]
    [InlineData("svc.uac")]
    [InlineData("svc.wscsvc")]
    [InlineData("task.Foo")]
    [InlineData("reg.EnableLUA")]
    public void Namespaced_ids_are_rejected_for_every_target_kind(string id)
    {
        foreach (var op in new Operation[]
        {
            Svc(id, ServiceStartType.Manual), new DisableScheduledTask { Task = Id(id), State = EnabledState.Disabled },
            Startup(id), new RemoveAppPackage { Package = Id(id) }, new SetRegistryValue { Setting = Id(id), Value = 0 },
        })
            Assert.True(Err(LintOne(WithOps(Entry(), op)), "CAT-TARGET-ID-NAMESPACE"), $"{id} {op.Kind()}");
    }

    [Fact]
    public void Reserved_prefixes_never_collide_with_allow_listed_registry_keys_or_safe_targets()
    {
        foreach (var key in EngineSettings.RegistrySettingKeys.Concat(TargetPolicy.KnownThirdPartySafeServices).Concat(TargetPolicy.KnownThirdPartySafeTasks))
            Assert.False(TargetPolicy.HasReservedNamespace(key), key);
        Assert.False(Has(LintOne(WithOps(Entry(), new SetRegistryValue { Setting = Id("shell.tips-and-suggestions"), Value = 1 })), "CAT-TARGET-ID-NAMESPACE"));
        Assert.True(TargetPolicy.HasReservedNamespace("SVC.x"));
        Assert.False(TargetPolicy.HasReservedNamespace("svcx.y"));
        Assert.False(TargetPolicy.HasReservedNamespace(".svc"));
    }

    [Theory]
    [InlineData("TrustedInstaller")]
    [InlineData("Microsoft.Windows.WaaSMedic.PerformRemediation")]
    [InlineData("microsoft-windows-waasmedic-performremediation")]
    [InlineData("WaaSMedicSvc")]
    [InlineData("UsoSvc-helper")]
    [InlineData("foo-wuauserv")]
    [InlineData("Schedule.Scan.UpdateOrchestrator")]
    public void Windows_update_routes_are_denied_for_every_target_kind_and_state(string id)
    {
        Assert.True(Weakens(Svc(id, ServiceStartType.Disabled)));
        Assert.True(Weakens(Svc(id, ServiceStartType.Manual)));
        Assert.True(Weakens(new DisableScheduledTask { Task = Id(id), State = EnabledState.Disabled }));
        Assert.True(Weakens(Startup(id)));
        Assert.True(Weakens(new RemoveAppPackage { Package = Id(id) }));
    }

    [Theory]
    [InlineData("DeviceGuard")]
    [InlineData("VirtualizationBasedSecurity")]
    [InlineData("vbs")]
    [InlineData("CredentialGuard")]
    [InlineData("LsaCfgFlags")]
    [InlineData("RunAsPPL")]
    [InlineData("SgrmBroker")]
    [InlineData("VulnerableDriverBlocklistEnable")]
    [InlineData("KernelShadowStacks")]
    [InlineData("SEHOP")]
    [InlineData("HypervisorEnforcedCodeIntegrity")]
    [InlineData("DisableExceptionChainValidation")]
    public void Exploit_protection_and_core_isolation_names_are_denied(string id)
    {
        Assert.True(Weakens(new SetRegistryValue { Setting = Id(id), Value = 0 }));
        Assert.True(Weakens(Svc(id, ServiceStartType.Manual)));
        Assert.True(SecurityDenyList.TryMatchIdentifier(id, out var cat));
        Assert.Equal(SecurityDenyList.ExploitProtection, cat);
    }

    [Fact]
    public void Short_exploit_protection_names_match_only_as_the_whole_identifier()
    {
        Assert.False(Weakens(Svc("vbs-helper", ServiceStartType.Manual)));
        Assert.False(Weakens(Svc("sehop-helper", ServiceStartType.Manual)));
    }

    [Fact]
    public void Protected_targets_are_exported_and_all_denied()
    {
        string[] mustContain = ["windefend", "wdnissvc", "sense", "mpssvc", "bfe", "bdesvc", "wuauserv", "usosvc", "waasmedicsvc", "trustedinstaller", "sgrmbroker", "securityhealthservice", "wscsvc"];
        foreach (var name in mustContain) Assert.Contains(name, SecurityDenyList.ProtectedTargets);
        foreach (var name in SecurityDenyList.ProtectedTargets)
        {
            Assert.True(SecurityDenyList.TryMatchIdentifier(name, out _), name);
            Assert.True(SecurityDenyList.IsProtected(name), name);
        }
        Assert.False(SecurityDenyList.IsProtected("FooHelper"));
    }

    // ---- follow-up review: dotted wrappers and NotReversible undo ----

    [Theory]
    [InlineData("vendor.bfe")]
    [InlineData("x.svc.sense")]
    [InlineData("foo.wscsvc")]
    [InlineData("acme.uac")]
    [InlineData("a.vbs")]
    [InlineData("vendor.sehop")]
    public void Dotted_wrappers_do_not_evade_the_whole_name_deny_rules(string id)
    {
        Assert.True(SecurityDenyList.TryMatchIdentifier(id, out _), id);
        Assert.True(Weakens(Svc(id, ServiceStartType.Manual)), id);
        Assert.True(SecurityDenyList.IsProtected(id), id);
    }

    [Fact]
    public void Dotted_wrapper_around_an_attack_surface_name_is_still_attack_surface()
    {
        Assert.True(TargetPolicy.IsAttackSurface("vendor.sshd"));
        Assert.True(Err(LintOne(SvcEntry("vendor.sshd", ServiceStartType.Manual, ServiceStartType.Disabled)), "CAT-ATTACK-SURFACE-ENABLE"));
        Assert.False(TargetPolicy.IsAttackSurface("vendor.sshd-helper"));
    }

    [Theory]
    [InlineData("x.svc.y")]
    [InlineData("vendor.task.y")]
    [InlineData("Contoso.Power.App")] // known safe-side false positive: a reserved word anywhere before the last dot
    public void Reserved_namespace_prefix_is_rejected_in_any_non_final_segment(string id)
    {
        Assert.True(TargetPolicy.HasReservedNamespace(id));
        Assert.True(Err(LintOne(WithOps(Entry(), Svc(id, ServiceStartType.Manual))), "CAT-TARGET-ID-NAMESPACE"));
    }

    [Fact]
    public void Not_reversible_entry_cannot_carry_an_undo_for_something_apply_did_not_change()
    {
        var clean = new CleanRegenerableLocation { Location = RegenerableLocation.ThumbnailCache };
        var enable = Startup("foo-other", EnabledState.Enabled);
        var e = WithOps(Entry("clean-thumbs"), clean) with { Operations = [clean, enable], Reversibility = Reversibility.NotReversible, Undo = [enable] };
        Assert.True(Err(LintOne(e), "CAT-UNDO-NOT-INVERSE"));
    }

    // ---- 7. Safe tier needs Reversible (or pure regenerable cleanup) ----

    [Theory]
    [InlineData(Reversibility.PartlyReversible)]
    [InlineData(Reversibility.NotReversible)]
    public void Safe_tier_requires_reversible_unless_all_operations_are_regenerable_cleanup(Reversibility r)
    {
        Assert.True(Err(LintOne(Entry() with { Reversibility = r, Undo = null }), "CAT-TIER-REVERSIBILITY"));
        var clean = new CleanRegenerableLocation { Location = RegenerableLocation.ThumbnailCache };
        var cleanEntry = WithOps(Entry("clean-thumbs"), clean) with { Tier = Tier.Safe, Reversibility = Reversibility.NotReversible };
        Assert.Empty(LintOne(cleanEntry));
        var mixed = cleanEntry with { Operations = [clean, Startup()], Apply = [clean, Startup()], Detect = [clean], Verify = [clean] };
        Assert.True(Err(LintOne(mixed), "CAT-TIER-REVERSIBILITY"));
    }

    // ---- minor: power ranges, uniqueness ----

    [Fact]
    public void Processor_state_ranges_cannot_cripple_the_cpu()
    {
        SetPowerSetting P(PowerSettingKey k, uint v) => new() { Setting = k, Source = PowerSource.Ac, Value = v };
        Assert.True(Err(LintOne(WithOps(Entry(), P(PowerSettingKey.ProcessorMaxState, 49))), "CAT-VALUE-OUT-OF-RANGE"));
        Assert.True(Err(LintOne(WithOps(Entry(), P(PowerSettingKey.ProcessorMaxState, 0))), "CAT-VALUE-OUT-OF-RANGE"));
        Assert.False(CatalogLinter.HasErrors(LintOne(WithOps(Entry(), P(PowerSettingKey.ProcessorMaxState, 50)))));
        Assert.True(Err(LintOne(WithOps(Entry(), P(PowerSettingKey.ProcessorMinState, 100))), "CAT-VALUE-OUT-OF-RANGE"));
        Assert.False(CatalogLinter.HasErrors(LintOne(WithOps(Entry(), P(PowerSettingKey.ProcessorMinState, 99)))));
    }

    [Fact]
    public void Duplicate_compatibility_items_are_rejected()
    {
        var c = Entry().Compatibility;
        Assert.True(Err(LintOne(Entry() with { Compatibility = c with { FeatureVersions = ["11-26H2", "11-26H2"] } }), "CAT-COMPAT-DUPLICATE"));
        Assert.True(Err(LintOne(Entry() with { Compatibility = c with { Editions = [WindowsEdition.Home, WindowsEdition.Home] } }), "CAT-COMPAT-DUPLICATE"));
        Assert.True(Err(LintOne(Entry() with { Compatibility = c with { Architectures = [CpuArchitecture.X64, CpuArchitecture.X64] } }), "CAT-COMPAT-DUPLICATE"));
    }
}

internal static class OpExtensions
{
    // test-side helper; Kind itself is internal to the Catalog assembly
    public static string Kind(this Operation op) => op.GetType().Name;
}
