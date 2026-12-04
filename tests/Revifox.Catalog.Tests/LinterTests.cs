using static Revifox.Catalog.Tests.Fx;

namespace Revifox.Catalog.Tests;

public class LinterTests
{
    // ---- valid ----

    [Fact]
    public void Valid_catalog_has_no_findings() => Assert.Empty(CatalogLinter.Lint(ValidCatalog()));

    [Fact]
    public void Valid_entry_with_every_op_kind_has_no_errors()
    {
        var ops = new Operation[]
        {
            new SetRegistryValue { Setting = Id("visual-effects.animate-windows"), Value = 0 },
            Svc("FooHelper", ServiceStartType.Manual),
            new DisableScheduledTask { Task = Id("foo-nightly-task"), State = EnabledState.Disabled },
            Startup(),
            new SetPowerSetting { Setting = PowerSettingKey.SleepTimeoutSeconds, Source = PowerSource.Ac, Value = 600 },
        };
        Assert.Empty(LintOne(WithOps(Entry(), ops)));
    }

    [Fact]
    public void Valid_remove_package_and_clean_entries_are_notreversible_needsok_and_clean()
    {
        var pkg = new RemoveAppPackage { Package = Id("Fake.TrialApp_1abc2def3ghij") };
        var clean = new CleanRegenerableLocation { Location = RegenerableLocation.WuDownloadCache };
        var e1 = WithOps(Entry("remove-trial-app"), pkg) with { Tier = Tier.NeedsOk, Reversibility = Reversibility.NotReversible, OemRole = OemRole.Bloat };
        var e2 = WithOps(Entry("clean-update-cache"), clean) with { Tier = Tier.Safe, Reversibility = Reversibility.NotReversible };
        Assert.Empty(CatalogLinter.Lint(Cat(e1, e2)));
    }

    [Fact]
    public void HasErrors_distinguishes_errors_from_warnings()
    {
        Assert.False(CatalogLinter.HasErrors([new(LintSeverity.Warning, "X", null, "m")]));
        Assert.True(CatalogLinter.HasErrors([new(LintSeverity.Error, "X", null, "m")]));
    }

    // ---- catalog level ----

    [Fact]
    public void Duplicate_ids_are_rejected()
    {
        var f = CatalogLinter.Lint(Cat(Entry("same-id"), Entry("same-id")));
        Assert.Contains(f, x => x.Code == "CAT-ID-DUPLICATE" && x.EntryId == "same-id" && x.Severity == LintSeverity.Error);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-5L)]
    public void Zero_or_negative_version_is_rejected(long v) =>
        Assert.True(Has(CatalogLinter.Lint(ValidCatalog() with { Version = v }), "CAT-VERSION", LintSeverity.Error));

    [Fact]
    public void Version_not_above_previous_is_rejected_and_above_is_accepted()
    {
        var prev = ValidCatalog() with { Version = 10 };
        Assert.True(Has(CatalogLinter.Lint(ValidCatalog() with { Version = 10 }, prev), "CAT-VERSION-NOT-MONOTONIC"));
        Assert.True(Has(CatalogLinter.Lint(ValidCatalog() with { Version = 9 }, prev), "CAT-VERSION-NOT-MONOTONIC"));
        Assert.False(Has(CatalogLinter.Lint(ValidCatalog() with { Version = 11 }, prev), "CAT-VERSION-NOT-MONOTONIC"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(-1)]
    public void Unsupported_schema_version_is_rejected(int v) =>
        Assert.True(Has(CatalogLinter.Lint(ValidCatalog() with { SchemaVersion = v }), "CAT-SCHEMA-VERSION", LintSeverity.Error));

    [Theory]
    [InlineData("")]
    [InlineData("1")]
    [InlineData("1.0")]
    [InlineData("v1.0.0")]
    [InlineData("1.0.0-beta")]
    [InlineData("1.0.0.0")]
    [InlineData("1.x.0")]
    [InlineData("99999.0.0")]
    public void Malformed_min_engine_version_is_rejected(string v) =>
        Assert.True(Has(CatalogLinter.Lint(ValidCatalog() with { MinEngineVersion = v }), "CAT-MIN-ENGINE-VERSION", LintSeverity.Error));

    [Fact]
    public void Empty_catalog_is_a_warning_not_an_error()
    {
        var f = CatalogLinter.Lint(Cat());
        Assert.True(Has(f, "CAT-EMPTY", LintSeverity.Warning));
        Assert.False(CatalogLinter.HasErrors(f));
    }

    // ---- ids and text ----

    [Theory]
    [InlineData("")]
    [InlineData("Upper-Case")]
    [InlineData("has space")]
    [InlineData("under_score")]
    [InlineData("-leading")]
    [InlineData("trailing-")]
    [InlineData("double--dash")]
    [InlineData("a/b")]
    public void Bad_entry_ids_are_rejected(string id) =>
        Assert.True(Has(LintOne(Entry(id)), "CAT-ID-FORMAT", LintSeverity.Error));

    [Fact]
    public void Overlong_entry_id_is_rejected() =>
        Assert.True(Has(LintOne(Entry(new string('a', 65))), "CAT-ID-FORMAT", LintSeverity.Error));

    [Theory]
    [InlineData("<b>bold</b>")]
    [InlineData("a > b")]
    [InlineData("Fish & chips")]
    [InlineData("use `code` here")]
    [InlineData("<script>alert(1)</script>")]
    public void Markup_characters_in_explanation_are_rejected(string text) =>
        Assert.True(Has(LintOne(Entry() with { Explanation = text }), "CAT-TEXT-MARKUP", LintSeverity.Error));

    [Fact]
    public void Markup_in_title_is_rejected() =>
        Assert.True(Has(LintOne(Entry() with { Title = "Turn <i>off</i> Foo" }), "CAT-TEXT-MARKUP", LintSeverity.Error));

    [Theory]
    [InlineData("line one\nline two")]
    [InlineData("tab\there")]
    [InlineData("nul\0char")]
    [InlineData("esc\u001b[31m red")]
    [InlineData("right-to-left override \u202E spoof")]
    [InlineData("zero\u200Bwidth")]
    public void Control_and_format_characters_are_rejected(string text) =>
        Assert.True(Has(LintOne(Entry() with { Explanation = text }), "CAT-TEXT-MARKUP", LintSeverity.Error));

    [Fact]
    public void Empty_or_overlong_text_is_rejected()
    {
        Assert.True(Has(LintOne(Entry() with { Title = "  " }), "CAT-TEXT-EMPTY", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Explanation = "" }), "CAT-TEXT-EMPTY", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Title = new string('t', 81) }), "CAT-TEXT-TOO-LONG", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Explanation = new string('e', 601) }), "CAT-TEXT-TOO-LONG", LintSeverity.Error));
    }

    [Theory]
    [InlineData("Visit https://example.test/now for details")]
    [InlineData("Open http://example.test")]
    [InlineData("See www.example.test")]
    [InlineData("Deletes C:\\Windows\\Temp\\x")]
    [InlineData("Runs from d:/tools/run")]
    [InlineData("Copies from \\\\server\\share")]
    [InlineData("Runs powershell with a switch")]
    [InlineData("Runs PowerShell -NoProfile")]
    [InlineData("Starts cmd to clean up")]
    [InlineData("Uses cleanup.ps1 to repair")]
    [InlineData("Runs fix.bat first")]
    public void Suspicious_shapes_in_prose_are_errors(string text) =>
        Assert.True(Has(LintOne(Entry() with { Explanation = text }), "CAT-TEXT-SUSPICIOUS", LintSeverity.Error));

    [Theory]
    [InlineData("Stops Foo.exe from starting")]
    [InlineData("Unloads foo.dll helper")]
    public void Exe_and_dll_names_in_prose_are_warnings_only(string text)
    {
        var f = LintOne(Entry() with { Explanation = text });
        Assert.True(Has(f, "CAT-TEXT-SUSPICIOUS", LintSeverity.Warning));
        Assert.False(CatalogLinter.HasErrors(f));
    }

    [Theory]
    [InlineData("helper.exe")]
    [InlineData("hook.dll")]
    [InlineData("run.ps1")]
    [InlineData("cmd.exe")]
    public void Executable_shapes_in_identifiers_are_errors(string target) =>
        Assert.True(Has(LintOne(WithOps(Entry(), new DisableStartupEntry { Entry = Id(target), State = EnabledState.Disabled })), "CAT-TEXT-SUSPICIOUS", LintSeverity.Error));

    [Fact]
    public void Words_merely_containing_cmd_or_http_are_not_flagged() =>
        Assert.Empty(LintOne(Entry() with { Explanation = "The scmd tool and the httpie tool are unrelated names here." }));

    // ---- enums ----

    [Fact]
    public void Undefined_enum_values_are_rejected()
    {
        Assert.True(Has(LintOne(Entry() with { Tier = (Tier)99 }), "CAT-ENUM-INVALID", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Reversibility = (Reversibility)99 }), "CAT-ENUM-INVALID"));
        Assert.True(Has(LintOne(Entry() with { OemRole = (OemRole)99 }), "CAT-ENUM-INVALID"));
        Assert.True(Has(LintOne(Entry() with { TargetPublisher = (TargetPublisher)99 }), "CAT-ENUM-INVALID"));
        Assert.True(Has(LintOne(Entry() with { DependencyChecks = [(DependencyCheck)99] }), "CAT-ENUM-INVALID"));
        Assert.True(Has(LintOne(Entry() with { Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = (ValidationStatus)99 }] }), "CAT-ENUM-INVALID"));
        Assert.True(Has(LintOne(WithOps(Entry(), Svc("FooHelper", (ServiceStartType)99))), "CAT-ENUM-INVALID"));
        Assert.True(Has(LintOne(WithOps(Entry(), new CleanRegenerableLocation { Location = (RegenerableLocation)99 })), "CAT-ENUM-INVALID"));
        Assert.True(Has(LintOne(WithOps(Entry(), new SetPowerSetting { Setting = (PowerSettingKey)99, Source = PowerSource.Ac, Value = 1 })), "CAT-ENUM-INVALID"));
        Assert.True(Has(LintOne(WithOps(Entry(), new DisableStartupEntry { Entry = Id("x"), State = (EnabledState)9 })), "CAT-ENUM-INVALID"));
        Assert.True(Has(LintOne(Entry() with { Compatibility = Entry().Compatibility with { Editions = [(WindowsEdition)99] } }), "CAT-ENUM-INVALID"));
    }

    // ---- compatibility ----

    [Fact]
    public void Empty_compatibility_lists_are_rejected()
    {
        var c = Entry().Compatibility;
        Assert.True(Has(LintOne(Entry() with { Compatibility = c with { FeatureVersions = [] } }), "CAT-COMPAT-EMPTY", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Compatibility = c with { Editions = [] } }), "CAT-COMPAT-EMPTY", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Compatibility = c with { Architectures = [] } }), "CAT-COMPAT-EMPTY", LintSeverity.Error));
    }

    [Theory]
    [InlineData("11")]
    [InlineData("11-24h2")]
    [InlineData("Windows 11 24H2")]
    [InlineData("11.24H2")]
    [InlineData("11-24H3")]
    public void Malformed_feature_versions_are_rejected(string v)
    {
        var e = Entry() with { Compatibility = Entry().Compatibility with { FeatureVersions = [v, "11-26H2"] } };
        Assert.True(Has(LintOne(e), "CAT-COMPAT-VERSION-FORMAT", LintSeverity.Error));
    }

    // ---- steps and reversibility ----

    [Fact]
    public void Entry_without_detect_is_rejected()
    {
        Assert.True(Has(LintOne(Entry() with { Detect = [] }), "CAT-DETECT-MISSING", LintSeverity.Error));
    }

    [Fact]
    public void Entry_without_apply_or_operations_is_rejected()
    {
        Assert.True(Has(LintOne(Entry() with { Apply = [] }), "CAT-APPLY-MISSING", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Operations = [] }), "CAT-OPS-EMPTY", LintSeverity.Error));
    }

    [Fact]
    public void Entry_without_verify_is_a_warning() =>
        Assert.True(Has(LintOne(Entry() with { Verify = [] }), "CAT-VERIFY-MISSING", LintSeverity.Warning));

    [Fact]
    public void Reversible_entry_without_undo_is_rejected()
    {
        Assert.True(Has(LintOne(Entry() with { Undo = null }), "CAT-UNDO-MISSING", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Undo = [] }), "CAT-UNDO-MISSING", LintSeverity.Error));
    }

    [Fact]
    public void Partly_reversible_may_omit_undo_and_notreversible_with_undo_warns()
    {
        Assert.Empty(LintOne(Entry() with { Reversibility = Reversibility.PartlyReversible, Undo = null, Tier = Tier.NeedsOk }));
        // spec section 7: Safe means reversible (or regenerable cleanup), so Safe + PartlyReversible is an error
        Assert.True(Has(LintOne(Entry() with { Reversibility = Reversibility.PartlyReversible, Undo = null }), "CAT-TIER-REVERSIBILITY", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Reversibility = Reversibility.NotReversible }), "CAT-UNDO-UNEXPECTED", LintSeverity.Warning));
    }

    [Fact]
    public void Operation_in_a_step_that_is_not_declared_is_rejected()
    {
        var e = Entry() with { Apply = [Startup(), Startup("another-entry")] };
        Assert.True(Has(LintOne(e), "CAT-STEP-UNDECLARED", LintSeverity.Error));
    }

    [Fact]
    public void Declared_operations_must_match_steps_in_every_parameter() =>
        Assert.True(Has(LintOne(Entry() with { Operations = [Startup()] }), "CAT-STEP-PARAM-MISMATCH", LintSeverity.Error)); // undo (Enabled) is not declared

    [Fact]
    public void Null_operation_is_rejected() =>
        Assert.True(Has(LintOne(Entry() with { Apply = [null!] }), "CAT-OP-NULL", LintSeverity.Error));

    [Fact]
    public void Remove_package_and_clean_location_must_be_notreversible()
    {
        var pkg = WithOps(Entry(), new RemoveAppPackage { Package = Id("Fake.App_1abc") }) with { Tier = Tier.NeedsOk, Reversibility = Reversibility.Reversible, Undo = [new RemoveAppPackage { Package = Id("Fake.App_1abc") }] };
        var clean = WithOps(Entry(), new CleanRegenerableLocation { Location = RegenerableLocation.TempSystem }) with { Reversibility = Reversibility.PartlyReversible };
        Assert.True(Has(LintOne(pkg), "CAT-REVERSIBILITY-MISMATCH", LintSeverity.Error));
        Assert.True(Has(LintOne(clean), "CAT-REVERSIBILITY-MISMATCH", LintSeverity.Error));
    }

    // ---- tier rules (spec section 7 table) ----

    [Fact]
    public void Safe_tier_on_microsoft_publisher_is_rejected() =>
        Assert.True(Has(LintOne(SpoolerEntry() with { Tier = Tier.Safe }), "CAT-TIER-MICROSOFT", LintSeverity.Error));

    [Theory]
    [InlineData("Spooler")]
    [InlineData("WSearch")]
    [InlineData("SysMain")]
    [InlineData("DiagTrack")]
    public void Safe_tier_on_known_windows_service_is_rejected_even_when_labelled_third_party(string service)
    {
        var e = SpoolerEntry() with { Tier = Tier.Safe, TargetPublisher = TargetPublisher.ThirdParty, DependencyChecks = [DependencyCheck.PrintersInstalled, DependencyCheck.SearchDependents] };
        var ops = new Operation[] { Svc(service, ServiceStartType.Manual) };
        e = e with { Operations = [.. ops, Svc(service, ServiceStartType.Automatic)], Apply = ops, Detect = ops, Verify = ops, Undo = [Svc(service, ServiceStartType.Automatic)] };
        // fails closed: not on the engine-side allow-list, whatever the entry declares
        Assert.True(Has(LintOne(e), "CAT-TIER-NOT-ALLOWLISTED", LintSeverity.Error));
    }

    [Theory]
    [InlineData(OemRole.UnknownOem)]
    [InlineData(OemRole.HardwareFunction)]
    public void Safe_tier_on_unknown_or_hardware_function_oem_is_rejected(OemRole role) =>
        Assert.True(Has(LintOne(Entry() with { OemRole = role }), "CAT-TIER-OEM", LintSeverity.Error));

    [Theory]
    [InlineData(OemRole.UnknownOem)]
    [InlineData(OemRole.HardwareFunction)]
    public void NeedsOk_on_unknown_or_hardware_function_oem_is_accepted(OemRole role) =>
        Assert.Empty(LintOne(Entry() with { OemRole = role, Tier = Tier.NeedsOk }));

    [Fact]
    public void Safe_tier_bloat_oem_is_accepted() => Assert.Empty(LintOne(Entry() with { OemRole = OemRole.Bloat }));

    [Fact]
    public void Safe_tier_app_removal_is_rejected()
    {
        var e = WithOps(Entry(), new RemoveAppPackage { Package = Id("Fake.App_1abc") }) with { Tier = Tier.Safe, Reversibility = Reversibility.NotReversible };
        Assert.True(Has(LintOne(e), "CAT-TIER-APP-REMOVAL", LintSeverity.Error));
    }

    [Fact]
    public void Microsoft_target_without_any_dependency_check_warns() =>
        Assert.True(Has(LintOne(SpoolerEntry() with { DependencyChecks = [], Operations = [Svc("FooMsSvc", ServiceStartType.Manual)], Apply = [Svc("FooMsSvc", ServiceStartType.Manual)], Detect = [Svc("FooMsSvc", ServiceStartType.Manual)], Verify = [Svc("FooMsSvc", ServiceStartType.Manual)], Undo = [Svc("FooMsSvc", ServiceStartType.Automatic)] }),
            "CAT-MS-NO-DEPENDENCY", LintSeverity.Warning));

    [Theory]
    [InlineData("Spooler", DependencyCheck.PrintersInstalled)]
    [InlineData("BthServ", DependencyCheck.BluetoothAdapter)]
    [InlineData("WSearch", DependencyCheck.SearchDependents)]
    public void Services_with_known_dependents_require_their_dependency_check(string service, DependencyCheck needed)
    {
        var ops = new Operation[] { Svc(service, ServiceStartType.Manual) };
        var undo = new Operation[] { Svc(service, ServiceStartType.Automatic) };
        var without = SpoolerEntry() with { DependencyChecks = [DependencyCheck.BatteryPresent], Operations = ops, Apply = ops, Detect = ops, Verify = ops, Undo = undo };
        var with = without with { DependencyChecks = [needed] };
        Assert.True(Has(LintOne(without), "CAT-DEPENDENCY-MISSING", LintSeverity.Error));
        Assert.False(Has(LintOne(with), "CAT-DEPENDENCY-MISSING"));
    }

    // ---- targets and parameters ----

    [Theory]
    [InlineData("C:\\Windows\\System32\\evil.exe")]
    [InlineData("\\\\server\\share\\x")]
    [InlineData("HKLM\\Software\\Foo")]
    [InlineData("https://example.test/x")]
    [InlineData("foo bar")]
    [InlineData("foo;bar")]
    [InlineData("foo/bar")]
    [InlineData("..\\x")]
    [InlineData("a..b")]
    [InlineData("%TEMP%")]
    [InlineData("")]
    [InlineData(".hidden")]
    public void Raw_paths_and_odd_shapes_are_not_valid_target_ids(string target)
    {
        var f = LintOne(WithOps(Entry(), new DisableStartupEntry { Entry = Id(target), State = EnabledState.Disabled }));
        Assert.True(Has(f, "CAT-TARGET-ID-FORMAT", LintSeverity.Error));
    }

    [Fact]
    public void Default_and_overlong_target_ids_are_rejected()
    {
        Assert.True(Has(LintOne(WithOps(Entry(), new DisableStartupEntry { Entry = default, State = EnabledState.Disabled })), "CAT-TARGET-ID-FORMAT"));
        Assert.True(Has(LintOne(WithOps(Entry(), new DisableStartupEntry { Entry = Id(new string('a', 129)), State = EnabledState.Disabled })), "CAT-TARGET-ID-FORMAT"));
    }

    [Fact]
    public void Registry_setting_outside_the_allow_list_is_rejected()
    {
        var f = LintOne(WithOps(Entry(), new SetRegistryValue { Setting = Id("some.other.setting"), Value = 1 }));
        Assert.True(Has(f, "CAT-REGISTRY-NOT-ALLOWLISTED", LintSeverity.Error));
    }

    [Fact]
    public void Registry_value_is_checked_against_the_code_declared_range()
    {
        SetRegistryValue V(uint v) => new() { Setting = Id("visual-effects.menu-show-delay-ms"), Value = v };
        Assert.Empty(LintOne(WithOps(Entry(), V(0))));
        Assert.Empty(LintOne(WithOps(Entry(), V(4000))));
        Assert.True(Has(LintOne(WithOps(Entry(), V(4001))), "CAT-VALUE-OUT-OF-RANGE", LintSeverity.Error));
        Assert.True(Has(LintOne(WithOps(Entry(), new SetRegistryValue { Setting = Id("game-mode.auto-mode"), Value = 2 })), "CAT-VALUE-OUT-OF-RANGE"));
    }

    [Fact]
    public void Power_setting_value_is_checked_against_the_code_declared_range()
    {
        SetPowerSetting P(PowerSettingKey k, uint v) => new() { Setting = k, Source = PowerSource.Dc, Value = v };
        Assert.Empty(LintOne(WithOps(Entry(), P(PowerSettingKey.ProcessorMaxState, 100))));
        Assert.True(Has(LintOne(WithOps(Entry(), P(PowerSettingKey.ProcessorMaxState, 101))), "CAT-VALUE-OUT-OF-RANGE", LintSeverity.Error));
        Assert.True(Has(LintOne(WithOps(Entry(), P(PowerSettingKey.UsbSelectiveSuspend, 2))), "CAT-VALUE-OUT-OF-RANGE"));
        Assert.True(Has(LintOne(WithOps(Entry(), P(PowerSettingKey.SleepTimeoutSeconds, 86_401))), "CAT-VALUE-OUT-OF-RANGE"));
    }

    // ---- validation status ----

    [Fact]
    public void Validation_for_a_feature_version_not_in_compatibility_is_rejected()
    {
        var e = Entry() with { Validation = [new ValidationRecord { FeatureVersion = "10-22H2", Status = ValidationStatus.Draft }] };
        Assert.True(Has(LintOne(e), "CAT-VAL-VERSION-NOT-COMPATIBLE", LintSeverity.Error));
    }

    [Fact]
    public void Duplicate_validation_records_per_feature_version_are_rejected()
    {
        var r = new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.Draft };
        Assert.True(Has(LintOne(Entry() with { Validation = [r, r with { Status = ValidationStatus.FakeTested }] }), "CAT-VAL-DUPLICATE", LintSeverity.Error));
    }

    [Theory]
    [InlineData(ValidationStatus.DevPcValidated)]
    [InlineData(ValidationStatus.BetaValidated)]
    [InlineData(ValidationStatus.Released)]
    public void Validated_or_released_entry_must_list_the_feature_version_it_was_tested_on(ValidationStatus status)
    {
        var bad = Entry() with { TestedOn = [], Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = status }] };
        var otherVersion = Entry() with { TestedOn = [new TestedBuild { FeatureVersion = "11-24H2", Build = 26100 }], Validation = bad.Validation };
        Assert.True(Has(LintOne(bad), "CAT-VAL-NO-TESTEDON", LintSeverity.Error));
        Assert.True(Has(LintOne(otherVersion), "CAT-VAL-NO-TESTEDON", LintSeverity.Error));
        Assert.False(Has(LintOne(Entry() with { Validation = bad.Validation }), "CAT-VAL-NO-TESTEDON"));
    }

    [Theory]
    [InlineData(ValidationStatus.DevPcValidated)]
    [InlineData(ValidationStatus.BetaValidated)]
    [InlineData(ValidationStatus.Released)]
    public void Validated_records_must_list_editions_that_are_a_subset_of_compatibility(ValidationStatus status)
    {
        ValidationRecord R(IReadOnlyList<WindowsEdition>? eds) => new() { FeatureVersion = "11-26H2", Status = status, Editions = eds };
        Assert.True(Has(LintOne(Entry() with { Validation = [R(null)] }), "CAT-VAL-EDITIONS", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Validation = [R([])] }), "CAT-VAL-EDITIONS", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Validation = [R([WindowsEdition.Enterprise])] }), "CAT-VAL-EDITIONS", LintSeverity.Error)); // not in compatibility (Home, Pro)
        Assert.True(Has(LintOne(Entry() with { Validation = [R([WindowsEdition.Pro, WindowsEdition.Pro])] }), "CAT-VAL-EDITIONS", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { Validation = [R([(WindowsEdition)42])] }), "CAT-ENUM-INVALID", LintSeverity.Error));
        Assert.False(Has(LintOne(Entry() with { Validation = [R([WindowsEdition.Pro])] }), "CAT-VAL-EDITIONS"));
        Assert.False(Has(LintOne(Entry() with { Validation = [R([WindowsEdition.Home, WindowsEdition.Pro])] }), "CAT-VAL-EDITIONS"));
    }

    [Theory]
    [InlineData(ValidationStatus.Draft)]
    [InlineData(ValidationStatus.FakeTested)]
    public void Records_below_devpc_may_omit_editions_but_a_listed_one_must_still_be_valid(ValidationStatus status)
    {
        Assert.Empty(LintOne(Entry() with { TestedOn = [], Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = status }] }));
        Assert.True(Has(LintOne(Entry() with { Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = status, Editions = [WindowsEdition.Education] }] }), "CAT-VAL-EDITIONS", LintSeverity.Error));
    }

    [Fact]
    public void An_unknown_member_in_a_validation_record_is_rejected_so_an_older_engine_cannot_ignore_editions()
    {
        // The fail-closed mechanism for the editions field: strict unmapped-member handling, not a schema bump.
        var json = CatalogJson.Serialize(Cat(Entry())).Replace("\"status\": \"DevPcValidated\"", "\"status\": \"DevPcValidated\", \"editionsV2\": [\"Pro\"]", StringComparison.Ordinal);
        Assert.Contains("editionsV2", json, StringComparison.Ordinal);
        Assert.Equal("CAT-JSON-INVALID", Assert.Throws<CatalogFormatException>(() => CatalogJson.Deserialize(json)).Code);
        var roundTrip = CatalogJson.Deserialize(CatalogJson.Serialize(Cat(Entry())));
        Assert.Equal([WindowsEdition.Pro], roundTrip.Entries[0].Validation[0].Editions!);
    }

    [Theory]
    [InlineData(ValidationStatus.Draft)]
    [InlineData(ValidationStatus.FakeTested)]
    public void Draft_and_fake_tested_need_no_tested_on(ValidationStatus status) =>
        Assert.Empty(LintOne(Entry() with { TestedOn = [], Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = status }] }));

    [Fact]
    public void Tested_on_with_bad_format_or_build_is_rejected()
    {
        Assert.True(Has(LintOne(Entry() with { TestedOn = [new TestedBuild { FeatureVersion = "26H2", Build = 26300 }] }), "CAT-TESTEDON-FORMAT", LintSeverity.Error));
        Assert.True(Has(LintOne(Entry() with { TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 0 }] }), "CAT-TESTEDON-FORMAT", LintSeverity.Error));
    }

    [Fact]
    public void Validation_status_must_not_regress_against_the_previous_catalog()
    {
        var released = Entry() with { TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }], Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.Released }] };
        var prev = Cat(released) with { Version = 5 };
        var regressed = Cat(Entry() with { Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated }] }) with { Version = 6 };
        var same = Cat(released) with { Version = 6 };
        Assert.True(Has(CatalogLinter.Lint(regressed, prev), "CAT-VAL-REGRESSION", LintSeverity.Error));
        Assert.False(Has(CatalogLinter.Lint(same, prev), "CAT-VAL-REGRESSION"));
    }

    // ---- JSON entry point and determinism ----

    [Fact]
    public void LintJson_reports_unknown_operation_types_as_errors()
    {
        var json = CatalogJson.Serialize(ValidCatalog()).Replace("\"SetServiceStartType\"", "\"RunPowerShell\"", StringComparison.Ordinal);
        Assert.Contains("RunPowerShell", json, StringComparison.Ordinal);
        var f = CatalogLinter.LintJson(json);
        Assert.Contains(f, x => x.Code == "CAT-OP-UNKNOWN" && x.Severity == LintSeverity.Error && x.EntryId is null);
    }

    [Fact]
    public void LintJson_reports_unknown_fields_and_garbage_as_errors()
    {
        var withExtra = CatalogJson.Serialize(ValidCatalog()).Replace("\"entries\"", "\"command\": \"calc.exe\", \"entries\"", StringComparison.Ordinal);
        Assert.True(Has(CatalogLinter.LintJson(withExtra), "CAT-JSON-INVALID", LintSeverity.Error));
        Assert.True(Has(CatalogLinter.LintJson("not json"), "CAT-JSON-INVALID", LintSeverity.Error));
    }

    [Fact]
    public void LintJson_lints_a_valid_document_clean() => Assert.Empty(CatalogLinter.LintJson(CatalogJson.Serialize(ValidCatalog())));

    [Fact]
    public void Findings_are_deterministically_ordered_regardless_of_entry_order()
    {
        var bad1 = Entry("zeta-entry") with { Detect = [], Explanation = "<b>x</b>" };
        var bad2 = Entry("alpha-entry") with { Apply = [], Tier = (Tier)9 };
        var bad3 = Entry("alpha-entry");
        var forward = CatalogLinter.Lint(Cat(bad1, bad2, bad3) with { Version = 0 });
        var reversed = CatalogLinter.Lint(Cat(bad3, bad2, bad1) with { Version = 0 });
        Assert.Equal(forward, reversed);
        Assert.True(forward.Count >= 4);
        Assert.Null(forward[0].EntryId); // catalog-level findings first
        var keys = forward.Select(f => (f.EntryId ?? "", f.Code)).ToList();
        Assert.Equal(keys.OrderBy(k => k.Item1, StringComparer.Ordinal).ThenBy(k => k.Item2, StringComparer.Ordinal).ToList(), keys);
        Assert.Equal(forward, CatalogLinter.Lint(Cat(bad1, bad2, bad3) with { Version = 0 })); // repeatable
    }

    // ---- robustness for catalogs built in code (the JSON path rejects these earlier) ----

    [Fact]
    public void Null_entry_is_a_finding_not_a_crash() =>
        Assert.True(Has(CatalogLinter.Lint(Cat(Entry(), null!)), "CAT-ENTRY-NULL", LintSeverity.Error));

    [Fact]
    public void Null_validation_element_with_a_previous_catalog_does_not_crash()
    {
        var prev = Cat(Entry()) with { Version = 1 };
        var e = Entry() with { Validation = [null!, new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated }] };
        Assert.False(Has(CatalogLinter.Lint(Cat(e) with { Version = 2 }, prev), "CAT-VAL-REGRESSION"));
        var prevWithNull = Cat(Entry() with { Validation = [null!] }) with { Version = 1 };
        _ = CatalogLinter.Lint(Cat(Entry()) with { Version = 2 }, prevWithNull); // must not throw
    }
}
