using System.Text.Json.Nodes;
using Revifox.CatalogView;
using Revifox.Core;
using static Revifox.Catalog.Tests.Fx;

namespace Revifox.Catalog.Tests;

/// <summary>(track A): schema v2 profiles, the target-template lint contract and the new gaming settings.</summary>
public class ProfileLintTests
{
    private static bool Err(IEnumerable<LintFinding> f, string code) => Has(f, code, LintSeverity.Error);

    internal static Profile Prof(string id = "gaming", Tier tier = Tier.NeedsOk, params string[] ids) => new()
    {
        Id = id,
        Title = "Gaming",
        Explanation = "A bundle of existing fixes. Every item still needs your OK.",
        Tier = tier,
        EntryIds = ids.Length == 0 ? ["disable-foo-helper-startup"] : ids,
    };

    private static Catalog WithProfiles(params Profile[] profiles) => ValidCatalog() with { Profiles = profiles };

    [Fact]
    public void A_profile_of_existing_entries_is_clean()
    {
        var findings = CatalogLinter.Lint(WithProfiles(Prof(ids: ["disable-foo-helper-startup", "disable-print-spooler"])));
        Assert.DoesNotContain(findings, f => f.Severity == LintSeverity.Error);
    }

    [Fact]
    public void A_catalog_without_profiles_is_still_valid() => Assert.False(CatalogLinter.HasErrors(CatalogLinter.Lint(ValidCatalog())));

    [Fact]
    public void An_unknown_entry_id_is_rejected()
    {
        var findings = CatalogLinter.Lint(WithProfiles(Prof(ids: ["no-such-entry"])));
        Assert.True(Err(findings, "CAT-PROFILE-ENTRY-MISSING"));
    }

    [Fact]
    public void Profile_ids_must_be_unique_slugs()
    {
        Assert.True(Err(CatalogLinter.Lint(WithProfiles(Prof("gaming"), Prof("gaming"))), "CAT-PROFILE-ID-DUPLICATE"));
        Assert.True(Err(CatalogLinter.Lint(WithProfiles(Prof("Gaming Profile"))), "CAT-PROFILE-ID-FORMAT"));
        Assert.True(Err(CatalogLinter.Lint(WithProfiles(Prof(new string('a', 65)))), "CAT-PROFILE-ID-FORMAT"));
    }

    [Fact]
    public void A_safe_profile_lists_safe_entries_only()
    {
        // disable-print-spooler is NeedsOk
        Assert.True(Err(CatalogLinter.Lint(WithProfiles(Prof("quiet", Tier.Safe, "disable-foo-helper-startup", "disable-print-spooler"))), "CAT-PROFILE-TIER"));
        Assert.False(Err(CatalogLinter.Lint(WithProfiles(Prof("quiet", Tier.Safe, "disable-foo-helper-startup"))), "CAT-PROFILE-TIER"));
        Assert.False(Err(CatalogLinter.Lint(WithProfiles(Prof("quiet", Tier.NeedsOk, "disable-foo-helper-startup", "disable-print-spooler"))), "CAT-PROFILE-TIER"));
    }

    [Fact]
    public void A_profile_never_lists_a_template_entry_in_any_tier()
    {
        var cat = Cat(Entry(), TemplateEntry()) with { Profiles = [Prof("a", Tier.NeedsOk, TemplateEntry().Id), Prof("b", Tier.Safe, TemplateEntry().Id)] };
        var findings = CatalogLinter.Lint(cat);
        Assert.Equal(2, findings.Count(f => f.Code == "CAT-PROFILE-TEMPLATE"));
    }

    [Fact]
    public void Profile_counts_are_bounded_and_entries_not_repeated()
    {
        Assert.True(Err(CatalogLinter.Lint(WithProfiles(Prof(ids: ["disable-foo-helper-startup", "disable-foo-helper-startup"]))), "CAT-PROFILE-ENTRY-DUPLICATE"));
        var many = Enumerable.Range(0, 65).Select(i => "entry-" + i).ToArray();
        Assert.True(Err(CatalogLinter.Lint(WithProfiles(Prof(ids: many))), "CAT-PROFILE-COUNT"));
        Assert.True(Err(CatalogLinter.Lint(WithProfiles(Prof() with { EntryIds = [] })), "CAT-PROFILE-EMPTY"));
        var profiles = Enumerable.Range(0, 17).Select(i => Prof("p" + i)).ToArray();
        Assert.True(Err(CatalogLinter.Lint(WithProfiles(profiles)), "CAT-PROFILE-COUNT"));
    }

    [Theory]
    [InlineData("<b>Gaming</b>")]
    [InlineData("Gaming‮txt")]
    [InlineData("See https://example.com")]
    [InlineData("")]
    public void Profile_text_is_plain_text_only(string text)
    {
        Assert.True(CatalogLinter.HasErrors(CatalogLinter.Lint(WithProfiles(Prof() with { Title = text }))));
        Assert.True(CatalogLinter.HasErrors(CatalogLinter.Lint(WithProfiles(Prof() with { Explanation = text }))));
    }

    [Fact]
    public void Profile_findings_are_attributed_to_the_profile_never_to_an_entry()
    {
        var findings = CatalogLinter.Lint(WithProfiles(Prof("disable-foo-helper-startup", Tier.NeedsOk, "no-such-entry")));
        Assert.All(findings.Where(f => f.Code.StartsWith("CAT-PROFILE", StringComparison.Ordinal)), f => Assert.StartsWith("profile:", f.EntryId, StringComparison.Ordinal));
        Assert.DoesNotContain(findings, f => f.EntryId == "disable-foo-helper-startup");
    }

    [Fact]
    public void An_undefined_profile_tier_is_rejected() =>
        Assert.True(Err(CatalogLinter.Lint(WithProfiles(Prof() with { Tier = (Tier)9 })), "CAT-ENUM-INVALID"));

    [Fact]
    public void Profiles_round_trip_through_json_and_the_schema()
    {
        var cat = Cat(Entry(), SpoolerEntry(), TemplateEntry()) with { SchemaVersion = CatalogSchema.CurrentVersion, Profiles = [Prof(ids: ["disable-foo-helper-startup", "disable-print-spooler"])] };
        var json = CatalogJson.Serialize(cat);
        var back = CatalogJson.Deserialize(json);
        Assert.Equal(CatalogSchema.CurrentVersion, back.SchemaVersion);
        Assert.Equal(cat.Profiles![0].EntryIds, back.Profiles![0].EntryIds);
        Assert.Equal(Tier.NeedsOk, back.Profiles[0].Tier);
        Assert.Equal(TargetTemplate.DiscoveredRunEntry, back.Entries.Last().TargetTemplate);
        Assert.Null(back.Entries[0].TargetTemplate);
        Assert.Empty(SchemaTests.Validate(JsonNode.Parse(json), SchemaTests.Schema));
    }

    [Fact]
    public void The_schema_rejects_a_bad_profile_and_an_unknown_template()
    {
        var json = CatalogJson.Serialize(ValidCatalog() with { Profiles = [Prof()] });
        var doc = JsonNode.Parse(json)!;
        doc["profiles"]![0]!["command"] = "calc";
        Assert.NotEmpty(SchemaTests.Validate(doc, SchemaTests.Schema));

        var doc2 = JsonNode.Parse(json)!;
        doc2["profiles"]![0]!["entryIds"]!.AsArray().Clear();
        Assert.NotEmpty(SchemaTests.Validate(doc2, SchemaTests.Schema));

        var doc3 = JsonNode.Parse(CatalogJson.Serialize(ValidCatalog()))!;
        doc3["entries"]![0]!["targetTemplate"] = "AnyRunEntry";
        Assert.NotEmpty(SchemaTests.Validate(doc3, SchemaTests.Schema));
    }

    [Fact]
    public void Json_rejects_null_profile_elements_and_unknown_members()
    {
        var doc = JsonNode.Parse(CatalogJson.Serialize(ValidCatalog() with { Profiles = [Prof()] }))!;
        doc["profiles"]![0]!["entryIds"]!.AsArray().Add(null);
        Assert.Equal("CAT-JSON-INVALID", Assert.Throws<CatalogFormatException>(() => CatalogJson.Deserialize(doc.ToJsonString())).Code);

        var doc2 = JsonNode.Parse(CatalogJson.Serialize(ValidCatalog() with { Profiles = [Prof()] }))!;
        doc2["profiles"]!.AsArray().Add(null);
        Assert.Equal("CAT-JSON-INVALID", Assert.Throws<CatalogFormatException>(() => CatalogJson.Deserialize(doc2.ToJsonString())).Code);

        var doc3 = JsonNode.Parse(CatalogJson.Serialize(ValidCatalog() with { Profiles = [Prof()] }))!;
        doc3["profiles"]![0]!["extra"] = 1;
        Assert.Equal("CAT-JSON-INVALID", Assert.Throws<CatalogFormatException>(() => CatalogJson.Deserialize(doc3.ToJsonString())).Code);
    }

    internal static CatalogEntry TemplateEntry(string target = TemplateTargets.DiscoveredRunPlaceholder) => Entry("disable-discovered-startup-item") with
    {
        Title = "Turn off an unknown third-party startup item",
        Explanation = "Turns off one startup item that Revifox found but does not recognise. Explained first, always needs your OK, reversible.",
        Tier = Tier.NeedsOk,
        OemRole = OemRole.UnknownOem,
        TargetTemplate = TargetTemplate.DiscoveredRunEntry,
        Operations = [Startup(target), Startup(target, EnabledState.Enabled)],
        Detect = [Startup(target)],
        Apply = [Startup(target)],
        Verify = [Startup(target)],
        Undo = [Startup(target, EnabledState.Enabled)],
    };
}

public class TemplateLintTests
{
    private static bool Err(IEnumerable<LintFinding> f, string code) => Has(f, code, LintSeverity.Error);

    private static CatalogEntry T(string target = TemplateTargets.DiscoveredRunPlaceholder) => ProfileLintTests.TemplateEntry(target);

    [Fact]
    public void The_template_entry_with_the_placeholder_is_clean() => Assert.DoesNotContain(LintOne(T()), f => f.Severity == LintSeverity.Error);

    [Fact]
    public void The_placeholder_matches_the_target_id_shape_and_is_not_a_namespaced_alias()
    {
        Assert.True(Id(TemplateTargets.DiscoveredRunPlaceholder).IsValid);
        Assert.False(TargetPolicy.HasReservedNamespace(TemplateTargets.DiscoveredRunPlaceholder));
        Assert.False(SecurityDenyList.IsProtected(TemplateTargets.DiscoveredRunPlaceholder));
    }

    [Fact]
    public void A_template_is_always_needs_ok_reversible_third_party_and_unknown_oem()
    {
        Assert.True(Err(LintOne(T() with { Tier = Tier.Safe }), "CAT-TEMPLATE-TIER"));
        Assert.True(Err(LintOne(T() with { Reversibility = Reversibility.PartlyReversible }), "CAT-TEMPLATE-REVERSIBILITY"));
        Assert.True(Err(LintOne(T() with { TargetPublisher = TargetPublisher.Microsoft }), "CAT-TEMPLATE-PUBLISHER"));
        foreach (var oem in new[] { OemRole.None, OemRole.Bloat, OemRole.HardwareFunction })
            Assert.True(Err(LintOne(T() with { OemRole = oem }), "CAT-TEMPLATE-OEM"), oem.ToString());
    }

    [Fact]
    public void A_template_never_passes_as_safe_even_if_it_claims_to_be()
    {
        var sneaky = T() with { Tier = Tier.Safe, OemRole = OemRole.None };
        var findings = LintOne(sneaky);
        Assert.True(Err(findings, "CAT-TEMPLATE-TIER"));
        Assert.True(CatalogLinter.HasErrors(findings));
    }

    [Fact]
    public void A_template_may_only_use_startup_operations_on_one_target()
    {
        var svc = new SetServiceStartType { Service = Id("FooHelper"), StartType = ServiceStartType.Disabled };
        var withService = T() with { Operations = [.. T().Operations, svc], Apply = [.. T().Apply, svc], Detect = [.. T().Detect, svc], Verify = [.. T().Verify, svc] };
        Assert.True(Err(LintOne(withService), "CAT-TEMPLATE-OPS"));

        var two = Startup("some-other-entry");
        var withTwoTargets = T() with { Operations = [.. T().Operations, two], Apply = [.. T().Apply, two], Detect = [.. T().Detect, two], Verify = [.. T().Verify, two] };
        Assert.True(Err(LintOne(withTwoTargets), "CAT-TEMPLATE-TARGET"));
    }

    [Fact]
    public void A_template_with_a_named_target_is_rejected() =>
        Assert.True(Err(LintOne(T("Spotify")), "CAT-TEMPLATE-TARGET"));

    [Fact]
    public void An_undefined_template_value_is_rejected() =>
        Assert.True(Err(LintOne(T() with { TargetTemplate = (TargetTemplate)7 }), "CAT-ENUM-INVALID"));

    public static TheoryData<string> Spellings => new() { TemplateTargets.DiscoveredRunPlaceholder, "Discovered-Run-Entry", "discovered_run_entry", "discovered-run-entry-" };

    [Fact]
    public void The_placeholder_is_rejected_in_every_operation_kind_and_step_of_a_normal_entry()
    {
        var id = TemplateTargets.DiscoveredRunPlaceholder;
        foreach (var op in new Operation[]
        {
            Startup(id), Svc(id, ServiceStartType.Manual), new DisableScheduledTask { Task = Id(id), State = EnabledState.Disabled },
            new RemoveAppPackage { Package = Id(id) }, new SetRegistryValue { Setting = Id(id), Value = 0 },
        })
            Assert.True(Err(LintOne(WithOps(Entry(), op)), "CAT-TARGET-PLACEHOLDER-MISPLACED"), op.Kind());
    }

    [Theory]
    [MemberData(nameof(Spellings))]
    public void Look_alike_spellings_of_the_placeholder_are_rejected_in_a_normal_entry(string spelling)
    {
        var e = Entry() with { Operations = [Startup(spelling), Startup(spelling, EnabledState.Enabled)], Detect = [Startup(spelling)], Apply = [Startup(spelling)], Verify = [Startup(spelling)], Undo = [Startup(spelling, EnabledState.Enabled)] };
        var findings = LintOne(e);
        // the exact spelling, or a spelling that normalizes to it, is reserved; "discovered-run-entry-" is a different word to the engine but still normalizes to it
        Assert.True(Err(findings, "CAT-TARGET-PLACEHOLDER-MISPLACED"), spelling);
    }

    [Fact]
    public void The_placeholder_in_a_template_is_rejected_for_every_step_but_startup_kinds_only()
    {
        // a template entry still may not smuggle the placeholder into a non-startup operation
        var svc = new SetServiceStartType { Service = Id(TemplateTargets.DiscoveredRunPlaceholder), StartType = ServiceStartType.Disabled };
        var t = T() with { Operations = [svc], Apply = [svc], Detect = [svc], Verify = [svc], Undo = null };
        Assert.True(Err(LintOne(t), "CAT-TARGET-PLACEHOLDER-MISPLACED"));
    }

    private static string Token(string name = "Some Vendor App", RunScope scope = RunScope.CurrentUser) => StartupTargetToken.For(scope, name);

    [Theory]
    [InlineData(RunScope.CurrentUser)]
    [InlineData(RunScope.Machine64)]
    [InlineData(RunScope.Machine32)]
    public void A_run_token_is_never_a_catalog_target_and_a_bound_id_only_when_the_engine_bound_it(RunScope scope)
    {
        var token = Token(scope: scope);
        Assert.True(TemplateTargets.IsBoundRunToken(token));
        Assert.True(Err(LintOne(T(token)), "CAT-TEMPLATE-TARGET"));
        Assert.True(Err(LintOne(T(token)), "CAT-TARGET-ID-NAMESPACE"));   // the dotted form gets no namespace waiver any more

        static CatalogEntry Normal(string target) => Entry() with { Tier = Tier.NeedsOk, Operations = [Startup(target), Startup(target, EnabledState.Enabled)], Detect = [Startup(target)], Apply = [Startup(target)], Verify = [Startup(target)], Undo = [Startup(target, EnabledState.Enabled)] };
        var findings = LintOne(Normal(token));
        Assert.True(Err(findings, "CAT-TARGET-PLACEHOLDER-MISPLACED"));
        Assert.True(Err(findings, "CAT-TARGET-ID-NAMESPACE"));

        // the dashed id the binder makes: rejected in any catalog entry (template or not), clean only when the engine names it as bound for this plan
        var boundId = token.Replace('.', '-');
        Assert.True(TemplateTargets.IsBoundTargetId(boundId));
        Assert.True(Err(LintOne(Normal(boundId)), "CAT-TARGET-PLACEHOLDER-MISPLACED"));
        Assert.True(Err(LintOne(T(boundId)), "CAT-TARGET-PLACEHOLDER-MISPLACED"));
        Assert.True(Err(CatalogLinter.Lint(Cat(Normal(boundId)), engineBoundStartupTargets: new HashSet<string> { "hkcu-other-0123456789ab" }), "CAT-TARGET-PLACEHOLDER-MISPLACED"));
        Assert.DoesNotContain(CatalogLinter.Lint(Cat(Normal(boundId)), engineBoundStartupTargets: new HashSet<string> { boundId }), f => f.Severity == LintSeverity.Error);
    }

    [Fact]
    public void A_token_in_the_wrong_operation_kind_is_rejected_even_inside_a_template()
    {
        var svc = new SetServiceStartType { Service = Id(Token()), StartType = ServiceStartType.Disabled };
        Assert.True(Err(LintOne(T() with { Operations = [svc], Apply = [svc], Detect = [svc], Verify = [svc], Undo = null }), "CAT-TARGET-PLACEHOLDER-MISPLACED"));
    }

    [Theory]
    [InlineData("hkcu.Some-App.0123456789ab")]   // uppercase in the slug
    [InlineData("hkcu.some-app.0123456789A")]    // short, uppercase hash
    [InlineData("hkcu.some-app.0123456789abc")]  // hash too long
    [InlineData("hkcu..0123456789ab")]           // empty slug
    [InlineData("svc.some-app.0123456789ab")]    // other reserved prefix
    public void Malformed_tokens_are_rejected_in_a_template(string target)
    {
        Assert.False(TemplateTargets.IsBoundRunToken(target));
        Assert.True(Err(LintOne(T(target)), "CAT-TEMPLATE-TARGET"));
        Assert.True(Err(LintOne(T(target)), "CAT-TARGET-ID-NAMESPACE"));
    }

    [Fact]
    public void A_token_with_an_unknown_scope_is_not_a_token()
    {
        Assert.False(TemplateTargets.IsBoundRunToken("hklm64.some-app.0123456789ab"));
        Assert.True(Err(LintOne(T("hklm64.some-app.0123456789ab")), "CAT-TEMPLATE-TARGET"));
    }

    [Fact]
    public void The_deny_list_still_applies_to_a_bound_token()
    {
        // a token built from a protected name keeps the protected word in its slug
        var token = Token("WinDefend");
        Assert.True(TemplateTargets.IsBoundRunToken(token));
        Assert.True(Err(LintOne(T(token)), "CAT-SECURITY-WEAKENING"));
        Assert.True(Err(LintOne(T(Token("Windows Defender SmartScreen"))), "CAT-SECURITY-WEAKENING"));
    }

    [Fact]
    public void The_engine_token_helper_and_the_lint_shape_agree_for_odd_names()
    {
        foreach (var name in new[] { "a", new string('x', 200), "Name With Spaces", "Ünïcode Näme", "dots.in.name", "-leading", "UPPER" })
            foreach (var scope in Enum.GetValues<RunScope>())
                Assert.True(TemplateTargets.IsBoundRunToken(StartupTargetToken.For(scope, name)), name);
    }
}

public class GamingSettingsTests
{
    [Theory]
    [InlineData("game-dvr.app-capture", 0u, 1u)]
    [InlineData("game-dvr.background-recording", 0u, 1u)]
    [InlineData("game-dvr.capture-hook", 0u, 1u)]
    [InlineData("game-bar.startup-panel", 0u, 1u)]
    [InlineData("graphics.hardware-gpu-scheduling", 1u, 2u)]
    public void New_gaming_settings_have_hard_coded_ranges(string key, uint min, uint max)
    {
        Assert.Contains(key, EngineSettings.RegistrySettingKeys);
        Assert.True(EngineSettings.TryGetRegistryRange(Id(key), out var range));
        Assert.Equal(new ValueRange(min, max), range);
        Assert.False(range.Contains(max + 1));
        Assert.False(SecurityDenyList.IsProtected(key));
        Assert.False(TargetPolicy.HasReservedNamespace(key));
    }

    [Fact]
    public void A_value_outside_the_gpu_scheduling_range_is_rejected()
    {
        var bad = Entry("gpu") with
        {
            Tier = Tier.NeedsOk, TargetPublisher = TargetPublisher.Microsoft,
            Operations = [new SetRegistryValue { Setting = Id("graphics.hardware-gpu-scheduling"), Value = 0 }, new SetRegistryValue { Setting = Id("graphics.hardware-gpu-scheduling"), Value = 2 }],
            Detect = [new SetRegistryValue { Setting = Id("graphics.hardware-gpu-scheduling"), Value = 0 }],
            Apply = [new SetRegistryValue { Setting = Id("graphics.hardware-gpu-scheduling"), Value = 0 }],
            Verify = [new SetRegistryValue { Setting = Id("graphics.hardware-gpu-scheduling"), Value = 0 }],
            Undo = [new SetRegistryValue { Setting = Id("graphics.hardware-gpu-scheduling"), Value = 2 }],
        };
        Assert.True(Has(LintOne(bad), "CAT-VALUE-OUT-OF-RANGE", LintSeverity.Error));
    }
}

/// <summary>The shipped <c>catalog/entries/*.json</c>, read the way the app reads them.</summary>
public class ShippedCatalogFileTests
{
    private static string EntriesDir => Path.Combine(SchemaTests.RepoRoot(), "catalog", "entries");

    private static List<(string File, Revifox.Catalog.Catalog Doc)> Docs() =>
        [.. Directory.EnumerateFiles(EntriesDir, "*.json").OrderBy(f => f, StringComparer.Ordinal).Select(f => (Path.GetFileName(f), CatalogJson.Deserialize(File.ReadAllText(f))))];

    private static Revifox.Catalog.Catalog Combined() => new()
    {
        SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 1,
        Entries = [.. Docs().SelectMany(d => d.Doc.Entries)],
        Profiles = [.. Docs().SelectMany(d => d.Doc.Profiles ?? [])],
    };

    [Fact]
    public void Every_file_is_schema_v2_conforms_to_the_json_schema_and_is_lint_clean_as_one_catalog()
    {
        foreach (var f in Directory.EnumerateFiles(EntriesDir, "*.json"))
        {
            var text = File.ReadAllText(f);
            Assert.Equal(CatalogSchema.CurrentVersion, CatalogJson.Deserialize(text).SchemaVersion);
            Assert.Empty(SchemaTests.Validate(JsonNode.Parse(text), SchemaTests.Schema));
        }
        var findings = CatalogLinter.Lint(Combined());
        Assert.False(CatalogLinter.HasErrors(findings), string.Join(Environment.NewLine, findings.Where(f => f.Severity == LintSeverity.Error).Select(f => $"{f.EntryId} {f.Code}: {f.Message}")));
    }

    /// <summary>The exact promoted set. A new DevPcValidated entry must come with Sandbox evidence AND an edit here, never by catalog edit alone.</summary>
    [Fact]
    public void Exactly_the_sandbox_validated_reversible_entries_are_DevPcValidated_and_only_for_24H2()
    {
        string[] expected =
        [
            "disable-ac-usb-selective-suspend", "disable-background-game-recording", "disable-ceip-consolidator-task", "disable-downloaded-maps-service",
            "disable-game-bar-startup-tips", "disable-game-capture", "disable-game-dvr-capture-hook", "disable-transparency-effects", "disable-window-animations",
            "enable-game-mode-auto", "lower-ac-processor-min-state", "reduce-menu-show-delay", "set-ac-display-timeout-15m", "set-ac-sleep-timeout-30m", "set-dc-display-timeout-5m", "set-dc-sleep-timeout-15m",
        ];
        var entries = Combined().Entries;
        var promoted = entries.Where(e => e.Validation.Any(v => v.Status >= ValidationStatus.DevPcValidated)).ToList();
        Assert.Equal(expected.Order(StringComparer.Ordinal), promoted.Select(e => e.Id).Order(StringComparer.Ordinal));
        Assert.All(promoted, e =>
        {
            Assert.Equal(Reversibility.Reversible, e.Reversibility);
            Assert.Null(e.TargetTemplate);
            var record = Assert.Single(e.Validation, v => v.Status >= ValidationStatus.DevPcValidated);
            Assert.Equal("11-24H2", record.FeatureVersion);
            // the Sandbox runs were Enterprise; Home/Pro/Education stay dry-run until they have their own evidence
            Assert.Equal([WindowsEdition.Enterprise], record.Editions!);
            Assert.Equal([WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Enterprise, WindowsEdition.Education], e.Compatibility.Editions);
            Assert.Equal([CpuArchitecture.X64], e.Compatibility.Architectures);
        });
    }

    [Fact]
    public void Every_shipped_entry_is_dry_run_only_with_one_apply_operation_and_no_pre_bound_token()
    {
        var entries = Combined().Entries;
        Assert.Equal(entries.Count, entries.Select(e => e.Id).Distinct(StringComparer.Ordinal).Count());
        foreach (var e in entries)
        {
            // Only a real Windows Sandbox run may make an entry DevPcValidated, and only for the build it ran on.
            Assert.Equal(["11-24H2", "11-25H2", "11-26H2"], e.Compatibility.FeatureVersions);
            Assert.All(e.Validation, v => Assert.Equal(v.FeatureVersion == "11-24H2" && e.TestedOn.Count == 1 ? ValidationStatus.DevPcValidated : ValidationStatus.FakeTested, v.Status));
            Assert.All(e.TestedOn, t => Assert.Equal(("11-24H2", 26100), (t.FeatureVersion, t.Build)));
            Assert.Single(e.Apply);
            Assert.DoesNotContain(e.Apply.Concat(e.Operations), o => o is DisableStartupEntry d && TemplateTargets.IsBoundRunToken(d.Entry.Value));
        }
    }

    [Fact]
    public void There_is_exactly_one_shipped_template_and_it_is_needs_ok_with_the_placeholder_only()
    {
        var template = Assert.Single(Combined().Entries, e => e.TargetTemplate == TargetTemplate.DiscoveredRunEntry);
        Assert.Equal("disable-discovered-startup-item", template.Id);
        var games = Combined().Entries.Where(e => e.TargetTemplate == TargetTemplate.SelectedGame).ToList();
        Assert.Equal(["run-selected-game-on-high-performance-gpu", "run-selected-game-on-power-saving-gpu"], games.Select(g => g.Id).Order(StringComparer.Ordinal));
        Assert.All(games, g =>
        {
            Assert.Equal(Tier.NeedsOk, g.Tier);
            Assert.Equal(Reversibility.Reversible, g.Reversibility);
            Assert.All(g.Operations, o => Assert.Equal(TemplateTargets.SelectedGamePlaceholder, ((SetPerAppGpuPreference)o).App.Value));
        });
        Assert.Equal(Tier.NeedsOk, template.Tier);
        Assert.Equal(Reversibility.Reversible, template.Reversibility);
        Assert.All(template.Operations, o => Assert.Equal(TemplateTargets.DiscoveredRunPlaceholder, ((DisableStartupEntry)o).Entry.Value));
    }

    [Fact]
    public void Shipped_profiles_are_gaming_laptop_battery_and_work_and_hold_no_template_or_unapproved_safe_claim()
    {
        var cat = Combined();
        Assert.Equal(["gaming", "laptop-battery", "work"], cat.Profiles!.Select(p => p.Id).Order(StringComparer.Ordinal));
        var byId = cat.Entries.ToDictionary(e => e.Id, StringComparer.Ordinal);
        foreach (var p in cat.Profiles!)
        {
            Assert.All(p.EntryIds, id => Assert.Null(byId[id].TargetTemplate));
            if (p.Tier == Tier.Safe) Assert.All(p.EntryIds, id => Assert.Equal(Tier.Safe, byId[id].Tier));
        }
    }

    [Fact]
    public void New_debloat_apps_are_needs_ok_and_not_reversible_and_nothing_touches_security_or_the_store()
    {
        var removals = Combined().Entries.Where(e => e.Apply.Any(o => o is RemoveAppPackage)).ToList();
        Assert.NotEmpty(removals);
        Assert.All(removals, e => { Assert.Equal(Tier.NeedsOk, e.Tier); Assert.Equal(Reversibility.NotReversible, e.Reversibility); });
        var text = string.Concat(Combined().Entries.SelectMany(e => e.Operations).Select(o => o.ToString()));
        foreach (var banned in new[] { "WindowsStore", "DesktopAppInstaller", "SecHealth", "Defender", "wuauserv", "Xbox", "Gaming" })
            Assert.DoesNotContain(banned, text, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>The read-only app view: projection, categories, lookup and fail-closed behaviour.</summary>
public sealed class CatalogViewTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "revifox-catview-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } }

    private void Write(string name, Revifox.Catalog.Catalog cat) => File.WriteAllText(Path.Combine(_dir, name), CatalogJson.Serialize(cat));

    private static Revifox.Catalog.Catalog Doc(IEnumerable<CatalogEntry> entries, params Profile[] profiles) =>
        Cat([.. entries]) with { Version = 1, Profiles = profiles.Length == 0 ? null : profiles };

    private static CatalogEntry Named(string id, string startupName) => Entry(id) with
    {
        Operations = [Startup(startupName), Startup(startupName, EnabledState.Enabled)], Detect = [Startup(startupName)], Apply = [Startup(startupName)],
        Verify = [Startup(startupName)], Undo = [Startup(startupName, EnabledState.Enabled)],
    };

    // ---- the shipped catalog ----

    [Fact]
    public void The_repository_catalog_is_found_by_the_development_fallback_and_projects_to_plain_records()
    {
        var dir = ShippedCatalog.Locate(AppContext.BaseDirectory);
        Assert.NotNull(dir);
        var snap = ShippedCatalog.Load(dir);
        Assert.True(snap.Available);
        Assert.Equal(0, snap.HiddenEntryCount);
        Assert.Equal(0, snap.HiddenProfileCount);
        Assert.Equal(56, snap.Entries.Count);
        Assert.Equal(snap.Entries.Select(e => e.Id).Order(StringComparer.Ordinal), snap.Entries.Select(e => e.Id));
        Assert.All(snap.Entries, e => Assert.Equal(CatalogValidation.FakeTested, e.Validation)); // weakest status across the supported versions
        Assert.Equal(3, snap.Profiles.Count);
        Assert.Equal(snap.Entries.Count, ShippedCatalog.Current.Entries.Count); // the cached instance reads the same folder
    }

    [Fact]
    public void Categories_come_from_the_file_and_the_template_is_flagged()
    {
        var snap = ShippedCatalog.Load(ShippedCatalog.Locate(AppContext.BaseDirectory));
        Assert.Equal(CatalogCategory.Startup, snap.Find("disable-spotify-startup")!.Category);
        Assert.Equal(CatalogCategory.Gaming, snap.Find("enable-game-mode-auto")!.Category);
        Assert.Equal(CatalogCategory.Debloat, snap.Find("remove-solitaire-collection-package")!.Category);
        Assert.Equal(CatalogCategory.Debloat, snap.Find("remove-tips-package")!.Category);
        Assert.Equal(CatalogCategory.Cleanup, snap.Find("clean-system-temp")!.Category);
        Assert.Equal(CatalogCategory.Other, snap.Find("disable-print-spooler-no-printers")!.Category);
        Assert.Equal(["disable-discovered-startup-item", "run-selected-game-on-high-performance-gpu", "run-selected-game-on-power-saving-gpu"], snap.Entries.Where(e => e.IsTemplate).Select(e => e.Id));
        var spotify = snap.Find("disable-spotify-startup")!;
        Assert.Equal(CatalogTier.Safe, spotify.Tier);
        Assert.Equal(CatalogReversibility.Reversible, spotify.Reversibility);
        Assert.Equal(["Spotify"], spotify.TargetIds);
        Assert.Equal(CatalogReversibility.NotReversible, snap.Find("remove-tips-package")!.Reversibility);
        Assert.Contains("work", snap.Find("remove-tips-package")!.ProfileIds);
        Assert.Contains("gaming", snap.Find("enable-game-mode-auto")!.ProfileIds);
    }

    [Fact]
    public void Run_value_lookup_matches_plain_names_case_insensitively_per_scope_and_never_the_template()
    {
        var snap = ShippedCatalog.Load(ShippedCatalog.Locate(AppContext.BaseDirectory));
        foreach (var scope in Enum.GetValues<RunScope>())
        {
            Assert.Equal("disable-spotify-startup", snap.ForRunValue(scope, "Spotify")!.Id);
            Assert.Equal("disable-spotify-startup", snap.ForRunValue(scope, "SPOTIFY")!.Id);
            Assert.Equal("disable-battlenet-startup", snap.ForRunValue(scope, "Battle.net")!.Id);
            Assert.Null(snap.ForRunValue(scope, "SomethingUnlisted"));
            Assert.Null(snap.ForRunValue(scope, TemplateTargets.DiscoveredRunPlaceholder));
        }
        Assert.Null(snap.ForRunValue(RunScope.CurrentUser, ""));
    }

    [Fact]
    public void A_pre_bound_token_in_a_normal_entry_is_hidden_not_matched()
    {
        var token = StartupTargetToken.For(RunScope.Machine64, "Some Vendor App");
        Write("startup.json", Doc([Named("disable-some-vendor-app", token)]));
        var snap = ShippedCatalog.Load(_dir);
        Assert.Null(snap.ForRunValue(RunScope.Machine64, "Some Vendor App"));
        Assert.Equal(1, snap.HiddenEntryCount);
    }

    [Fact]
    public void A_validated_record_shows_its_status_only_when_it_covers_every_compatible_edition()
    {
        static CatalogEntry With(string id, params WindowsEdition[] eds)
        {
            var e = Named(id, id);
            return e with
            {
                Compatibility = e.Compatibility with { FeatureVersions = ["11-26H2"] },
                Validation = [.. e.Validation.Select(v => v with { Status = ValidationStatus.DevPcValidated, Editions = eds })],
            };
        }
        Write("startup.json", Doc([With("disable-partial", WindowsEdition.Pro), With("disable-all", WindowsEdition.Home, WindowsEdition.Pro)]));
        var snap = ShippedCatalog.Load(_dir);
        Assert.Equal(CatalogValidation.FakeTested, snap.Find("disable-partial")!.Validation);
        Assert.Equal(CatalogValidation.DevPcValidated, snap.Find("disable-all")!.Validation);
    }

    // ---- fail closed ----

    [Fact]
    public void An_entry_with_a_lint_error_is_hidden_and_the_others_stay()
    {
        var bad = Named("disable-bad", "Bad") with { Explanation = "<b>click</b>" };
        Write("startup.json", Doc([Named("disable-good", "Good"), bad]));
        var snap = ShippedCatalog.Load(_dir);
        Assert.True(snap.Available);
        Assert.Equal(["disable-good"], snap.Entries.Select(e => e.Id));
        Assert.Equal(1, snap.HiddenEntryCount);
        Assert.Null(snap.Find("disable-bad"));
        Assert.Null(snap.ForRunValue(RunScope.CurrentUser, "Bad"));
    }

    [Fact]
    public void A_duplicated_id_across_files_hides_both_holders()
    {
        Write("startup.json", Doc([Named("disable-dup", "One"), Named("disable-other", "Other")]));
        Write("gaming.json", Doc([Named("disable-dup", "Two")]));
        var snap = ShippedCatalog.Load(_dir);
        Assert.Equal(["disable-other"], snap.Entries.Select(e => e.Id));
        Assert.Equal(2, snap.HiddenEntryCount);
    }

    [Fact]
    public void A_file_that_does_not_parse_or_has_another_schema_contributes_nothing()
    {
        Write("startup.json", Doc([Named("disable-good", "Good")]));
        File.WriteAllText(Path.Combine(_dir, "broken.json"), "{ not json");
        Write("future.json", Doc([Named("disable-future", "Future")]) with { SchemaVersion = CatalogSchema.CurrentVersion + 1 });
        File.WriteAllText(Path.Combine(_dir, "notes.txt"), "ignored");
        var snap = ShippedCatalog.Load(_dir);
        Assert.Equal(["disable-good"], snap.Entries.Select(e => e.Id));
    }

    [Fact]
    public void A_missing_folder_or_too_many_files_is_unavailable_not_an_exception()
    {
        Assert.False(ShippedCatalog.Load(Path.Combine(_dir, "nope")).Available);
        Assert.False(ShippedCatalog.Load(null).Available);
        for (var i = 0; i < 65; i++) File.WriteAllText(Path.Combine(_dir, $"f{i}.json"), "{}");
        Assert.False(ShippedCatalog.Load(_dir).Available);
    }

    [Fact]
    public void A_faulty_profile_is_hidden_and_a_profile_listing_a_hidden_entry_is_hidden_too()
    {
        var good = Named("disable-good", "Good");
        var bad = Named("disable-bad", "Bad") with { Explanation = "<b>x</b>" };
        Write("startup.json", Doc([good, bad],
            ProfileLintTests.Prof("fine", Tier.NeedsOk, "disable-good"),
            ProfileLintTests.Prof("missing", Tier.NeedsOk, "no-such-entry"),
            ProfileLintTests.Prof("lists-bad", Tier.NeedsOk, "disable-good", "disable-bad"),
            ProfileLintTests.Prof("safe-with-needs-ok", Tier.Safe, "disable-good", "disable-print-spooler")));
        var snap = ShippedCatalog.Load(_dir);
        Assert.Equal(["fine"], snap.Profiles.Select(p => p.Id));
        Assert.Equal(3, snap.HiddenProfileCount);
        Assert.Equal(["fine"], snap.Find("disable-good")!.ProfileIds);
    }

    [Fact]
    public void A_profile_with_the_id_of_an_entry_does_not_hide_that_entry()
    {
        Write("startup.json", Doc([Named("disable-good", "Good")], ProfileLintTests.Prof("disable-good", Tier.NeedsOk, "no-such-entry")));
        var snap = ShippedCatalog.Load(_dir);
        Assert.Equal(["disable-good"], snap.Entries.Select(e => e.Id));
        Assert.Empty(snap.Profiles);
    }

    [Fact]
    public void A_catalog_level_fault_leaves_nothing_visible()
    {
        var profiles = Enumerable.Range(0, 17).Select(i => ProfileLintTests.Prof("p" + i, Tier.NeedsOk, "disable-good")).ToArray();
        Write("startup.json", Doc([Named("disable-good", "Good")], profiles));
        var snap = ShippedCatalog.Load(_dir);
        Assert.False(snap.Available);
        Assert.Empty(snap.Entries);
        Assert.Empty(snap.Profiles);
    }

    [Fact]
    public void A_template_entry_is_projected_but_never_matches_a_run_value_and_cannot_join_a_profile()
    {
        Write("startup.json", Doc([ProfileLintTests.TemplateEntry(), Named("disable-good", "Good")],
            ProfileLintTests.Prof("with-template", Tier.NeedsOk, "disable-good", "disable-discovered-startup-item")));
        var snap = ShippedCatalog.Load(_dir);
        Assert.True(snap.Find("disable-discovered-startup-item")!.IsTemplate);
        Assert.Empty(snap.Profiles);
        Assert.Null(snap.ForRunValue(RunScope.CurrentUser, TemplateTargets.DiscoveredRunPlaceholder));
    }

    // ---- locating ----

    [Fact]
    public void The_staged_folder_next_to_the_exe_wins_and_the_development_walk_needs_the_solution_file()
    {
        var staged = Directory.CreateDirectory(Path.Combine(_dir, "app", "catalog", "entries")).FullName;
        Assert.Equal(staged, ShippedCatalog.Locate(Path.Combine(_dir, "app")));

        var tree = Directory.CreateDirectory(Path.Combine(_dir, "tree")).FullName;
        Directory.CreateDirectory(Path.Combine(tree, "catalog", "entries"));
        var deep = Directory.CreateDirectory(Path.Combine(tree, "src", "App", "bin")).FullName;
        Assert.Null(ShippedCatalog.Locate(deep)); // a stray catalog folder without the solution file is not trusted
        File.WriteAllText(Path.Combine(tree, "Revifox.sln"), "");
        Assert.Equal(Path.Combine(tree, "catalog", "entries"), ShippedCatalog.Locate(deep));
    }
}
