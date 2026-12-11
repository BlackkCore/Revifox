using static Revifox.Catalog.Tests.Fx;

namespace Revifox.Catalog.Tests;

public class JsonTests
{
    private static string Valid() => CatalogJson.Serialize(ValidCatalog());

    private static CatalogFormatException Rejects(string json) => Assert.Throws<CatalogFormatException>(() => CatalogJson.Deserialize(json));

    private static string Swap(string json, string from, string to)
    {
        Assert.Contains(from, json, StringComparison.Ordinal);
        return json.Replace(from, to, StringComparison.Ordinal);
    }

    [Fact]
    public void Round_trip_is_stable_and_lints_clean()
    {
        var json = Valid();
        var back = CatalogJson.Deserialize(json);
        Assert.Equal(json, CatalogJson.Serialize(back));
        Assert.Equal(2, back.Entries.Count);
        Assert.Equal("disable-foo-helper-startup", back.Entries[0].Id);
        Assert.Empty(CatalogLinter.Lint(back));
    }

    [Fact]
    public void Every_operation_type_round_trips_with_its_parameters()
    {
        Operation[] ops =
        [
            new SetRegistryValue { Setting = Id("game-mode.auto-mode"), Value = 1 },
            Svc("FooHelper", ServiceStartType.AutomaticDelayed),
            new DisableScheduledTask { Task = Id("foo-task"), State = EnabledState.Disabled },
            Startup("foo", EnabledState.Enabled),
            new RemoveAppPackage { Package = Id("Fake.App_1abc") },
            new CleanRegenerableLocation { Location = RegenerableLocation.ThumbnailCache },
            new SetPowerSetting { Setting = PowerSettingKey.ProcessorMinState, Source = PowerSource.Dc, Value = 5 },
        ];
        Assert.Equal(7, ops.Select(o => o.GetType()).Distinct().Count());
        var cat = Cat(Entry() with { Operations = ops, Apply = ops, Detect = ops, Verify = ops });
        var back = CatalogJson.Deserialize(CatalogJson.Serialize(cat));
        Assert.Equal(ops, back.Entries[0].Apply); // records compare structurally; the list order and types survive
    }

    [Fact]
    public void Undo_is_omitted_when_null_and_stays_null()
    {
        var json = CatalogJson.Serialize(Cat(Entry() with { Reversibility = Reversibility.NotReversible, Undo = null }));
        Assert.DoesNotContain("\"undo\"", json, StringComparison.Ordinal);
        Assert.Null(CatalogJson.Deserialize(json).Entries[0].Undo);
    }

    [Fact]
    public void Operations_carry_a_discriminator_and_camel_case_properties()
    {
        var json = Valid();
        Assert.Contains("\"op\": \"DisableStartupEntry\"", json, StringComparison.Ordinal);
        Assert.Contains("\"schemaVersion\"", json, StringComparison.Ordinal);
        Assert.Contains("\"tier\": \"Safe\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Unknown_field_at_catalog_entry_and_operation_level_is_rejected()
    {
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"entries\"", "\"x\": 1, \"entries\"")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"title\"", "\"command\": \"calc.exe\", \"title\"")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"entry\": \"foo-helper\"", "\"entry\": \"foo-helper\", \"path\": \"C:\\\\x.exe\"")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"build\": 26300", "\"build\": 26300, \"url\": \"http://x\"")).Code);
    }

    [Fact]
    public void Unknown_operation_type_is_rejected()
    {
        var e = Rejects(Swap(Valid(), "\"DisableStartupEntry\"", "\"RunScript\""));
        Assert.Equal("CAT-OP-UNKNOWN", e.Code);
    }

    [Fact]
    public void Missing_discriminator_is_rejected()
    {
        var json = Swap(Valid(), "\"op\": \"DisableStartupEntry\",", "");
        Assert.Equal("CAT-OP-UNKNOWN", Rejects(json).Code);
    }

    [Fact]
    public void Discriminator_may_appear_after_other_properties()
    {
        var root = System.Text.Json.Nodes.JsonNode.Parse(Valid())!;
        var op = root["entries"]![1]!["apply"]![0]!.AsObject();
        var disc = op["op"]!.GetValue<string>();
        op.Remove("op");
        op["op"] = disc; // now last
        var cat = CatalogJson.Deserialize(root.ToJsonString());
        Assert.Equal("Spooler", ((SetServiceStartType)cat.Entries[1].Apply[0]).Service.Value);
    }

    [Fact]
    public void Numeric_unknown_and_wrongly_cased_enum_values_are_rejected()
    {
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"tier\": \"Safe\"", "\"tier\": 0")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"tier\": \"Safe\"", "\"tier\": \"safe\"")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"tier\": \"Safe\"", "\"tier\": \"Dangerous\"")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"tier\": \"Safe\"", "\"tier\": \"Safe, NeedsOk\"")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"tier\": \"Safe\"", "\"tier\": \"7\"")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"startType\": \"Manual\"", "\"startType\": 99")).Code);
    }

    [Fact]
    public void Missing_required_and_null_members_are_rejected()
    {
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"schemaVersion\": 2,", "")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"minEngineVersion\": \"1.0.0\"", "\"minEngineVersion\": null")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"entry\": \"foo-helper\",", "")).Code);
    }

    [Fact]
    public void Wrongly_typed_values_are_rejected()
    {
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"entry\": \"foo-helper\"", "\"entry\": 5")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"version\": 7", "\"version\": \"7\"")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"version\": 7", "\"version\": 7.5")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects("[]").Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects("null").Code);
    }

    [Fact]
    public void Duplicate_properties_comments_and_trailing_commas_are_rejected()
    {
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"tier\": \"Safe\"", "\"tier\": \"NeedsOk\", \"tier\": \"Safe\"")).Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects("/* c */" + Valid()).Code);
        var trimmed = Valid().TrimEnd();
        Assert.Equal("CAT-JSON-INVALID", Rejects(trimmed.Insert(trimmed.Length - 1, ",")).Code);
    }

    [Fact]
    public void Malformed_and_oversized_documents_are_rejected()
    {
        Assert.Equal("CAT-JSON-INVALID", Rejects("{").Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects("").Code);
        Assert.Equal("CAT-JSON-INVALID", Rejects(new string(' ', CatalogJson.MaxJsonChars + 1)).Code);
    }

    [Fact]
    public void Deep_nesting_is_rejected_rather_than_overflowing()
    {
        var deep = new string('[', 5000) + new string(']', 5000);
        Assert.Equal("CAT-JSON-INVALID", Rejects(deep).Code);
    }

    [Fact]
    public void A_catalog_with_an_out_of_range_value_deserializes_but_fails_lint()
    {
        var json = Swap(CatalogJson.Serialize(Cat(WithOps(Entry(), new SetRegistryValue { Setting = Id("game-mode.auto-mode"), Value = 1 }))), "\"value\": 1", "\"value\": 4000000000");
        var cat = CatalogJson.Deserialize(json);
        Assert.True(Has(CatalogLinter.Lint(cat), "CAT-VALUE-OUT-OF-RANGE"));
    }

    // ---- discriminator and metadata adversarial input (fail closed) ----

    [Fact]
    public void Duplicate_op_keys_are_rejected()
    {
        var same = Swap(Valid(), "\"op\": \"DisableStartupEntry\",", "\"op\": \"DisableStartupEntry\", \"op\": \"DisableStartupEntry\",");
        Rejects(same);
        // one valid and one unknown discriminator: the unknown one must be seen, whichever order
        Assert.Equal("CAT-OP-UNKNOWN", Rejects(Swap(Valid(), "\"op\": \"DisableStartupEntry\",", "\"op\": \"RunScript\", \"op\": \"DisableStartupEntry\",")).Code);
        Assert.Equal("CAT-OP-UNKNOWN", Rejects(Swap(Valid(), "\"op\": \"DisableStartupEntry\",", "\"op\": \"DisableStartupEntry\", \"op\": \"RunScript\",")).Code);
    }

    [Theory]
    [InlineData("disableStartupEntry")]
    [InlineData("DISABLESTARTUPENTRY")]
    [InlineData("DisableStartupEntry ")]
    public void Wrong_case_or_padded_discriminator_is_rejected(string disc) =>
        Assert.Equal("CAT-OP-UNKNOWN", Rejects(Swap(Valid(), "\"DisableStartupEntry\"", "\"" + disc + "\"")).Code);

    [Fact]
    public void Non_string_discriminator_is_rejected() =>
        Assert.Equal("CAT-OP-UNKNOWN", Rejects(Swap(Valid(), "\"op\": \"DisableStartupEntry\",", "\"op\": 5,")).Code);

    [Theory]
    [InlineData("$type", "\"DisableStartupEntry\"")]
    [InlineData("$id", "\"1\"")]
    [InlineData("$ref", "\"1\"")]
    public void Metadata_keys_inside_an_operation_are_rejected(string key, string value) =>
        Rejects(Swap(Valid(), "\"op\": \"DisableStartupEntry\",", "\"op\": \"DisableStartupEntry\", \"" + key + "\": " + value + ","));

    [Theory]
    [InlineData("$type", "\"SetRegistryValue\"")]
    [InlineData("$id", "\"1\"")]
    [InlineData("$ref", "\"1\"")]
    public void Metadata_keys_at_catalog_and_entry_level_are_rejected(string key, string value)
    {
        Rejects(Swap(Valid(), "\"entries\"", "\"" + key + "\": " + value + ", \"entries\""));
        Rejects(Swap(Valid(), "\"title\"", "\"" + key + "\": " + value + ", \"title\""));
    }

    [Fact]
    public void Unknown_operation_detection_does_not_depend_on_exception_message_text()
    {
        // the unknown discriminator is nested deep and in a non-apply step; the structured scan still names it
        var root = System.Text.Json.Nodes.JsonNode.Parse(Valid())!;
        root["entries"]![0]!["verify"]![0]!["op"] = "RunPowerShell";
        Assert.Equal("CAT-OP-UNKNOWN", Rejects(root.ToJsonString()).Code);
        // an entry named like a discriminator in text must not confuse it: a bad enum value stays CAT-JSON-INVALID
        Assert.Equal("CAT-JSON-INVALID", Rejects(Swap(Valid(), "\"tier\": \"Safe\"", "\"tier\": \"discriminator\"")).Code);
    }

    [Theory]
    [InlineData("entries")]
    [InlineData("apply")]
    [InlineData("detect")]
    [InlineData("operations")]
    [InlineData("undo")]
    [InlineData("validation")]
    [InlineData("testedOn")]
    [InlineData("dependencyChecks")]
    [InlineData("featureVersions")]
    [InlineData("editions")]
    public void Null_elements_inside_arrays_are_rejected_at_parse_time(string array)
    {
        var root = System.Text.Json.Nodes.JsonNode.Parse(Valid())!;
        var holder = array == "entries" ? root.AsObject()
            : array is "featureVersions" or "editions" ? root["entries"]![0]!["compatibility"]!.AsObject()
            : root["entries"]![0]!.AsObject();
        holder[array]!.AsArray().Add(null);
        Assert.Equal("CAT-JSON-INVALID", Rejects(root.ToJsonString()).Code);
    }
}
