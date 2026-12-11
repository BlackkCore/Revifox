using System.Reflection;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using static Revifox.Catalog.Tests.Fx;

namespace Revifox.Catalog.Tests;

/// <summary>
/// catalog/schema/catalog.schema.json is hand-written. No validator package is allowed in the build, so this file carries a small
/// validator for exactly the keywords the schema uses, plus drift tests that pin the schema to the C# model.
/// </summary>
public class SchemaTests
{
    internal static readonly JsonNode Schema = JsonNode.Parse(File.ReadAllText(SchemaPath()))!;

    internal static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln"))) dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Revifox.sln not found above " + AppContext.BaseDirectory);
    }

    private static string SchemaPath() => Path.Combine(RepoRoot(), "catalog", "schema", "catalog.schema.json");

    // ---- mini validator (type, const, enum, pattern, min/max, minItems, maxLength, required, properties, additionalProperties:false,
    // items, uniqueItems, $ref, oneOf, allOf) ----

    internal static List<string> Validate(JsonNode? value, JsonNode schema, string path = "$")
    {
        var errors = new List<string>();
        var obj = schema.AsObject();
        if (obj.TryGetPropertyValue("$ref", out var r))
        {
            var name = r!.GetValue<string>().Replace("#/$defs/", "", StringComparison.Ordinal);
            return Validate(value, Schema["$defs"]![name]!, path);
        }
        if (obj.TryGetPropertyValue("allOf", out var all))
            foreach (var s in all!.AsArray()) errors.AddRange(Validate(value, s!, path));
        if (obj.TryGetPropertyValue("oneOf", out var one))
        {
            var passing = one!.AsArray().Count(s => Validate(value, s!, path).Count == 0);
            if (passing != 1) errors.Add($"{path}: oneOf matched {passing} schemas");
        }
        if (obj.TryGetPropertyValue("const", out var c) && !JsonNode.DeepEquals(value, c)) errors.Add($"{path}: const mismatch");
        if (obj.TryGetPropertyValue("enum", out var en) && !en!.AsArray().Any(x => JsonNode.DeepEquals(x, value))) errors.Add($"{path}: not in enum");
        if (obj.TryGetPropertyValue("type", out var t))
        {
            var ok = t!.GetValue<string>() switch
            {
                "object" => value is JsonObject,
                "array" => value is JsonArray,
                "string" => value is JsonValue sv && sv.TryGetValue<string>(out _),
                "integer" => value is JsonValue iv && iv.TryGetValue<long>(out _),
                _ => false,
            };
            if (!ok) { errors.Add($"{path}: wrong type"); return errors; }
        }
        if (value is JsonValue v && v.TryGetValue<string>(out var str))
        {
            if (obj.TryGetPropertyValue("pattern", out var p) && !Regex.IsMatch(str, p!.GetValue<string>(), RegexOptions.CultureInvariant)) errors.Add($"{path}: pattern");
            if (obj.TryGetPropertyValue("maxLength", out var ml) && str.Length > ml!.GetValue<int>()) errors.Add($"{path}: maxLength");
        }
        if (value is JsonValue nv && nv.TryGetValue<long>(out var num))
        {
            if (obj.TryGetPropertyValue("minimum", out var mn) && num < mn!.GetValue<long>()) errors.Add($"{path}: minimum");
            if (obj.TryGetPropertyValue("maximum", out var mx) && num > mx!.GetValue<long>()) errors.Add($"{path}: maximum");
        }
        if (value is JsonArray arr)
        {
            if (obj.TryGetPropertyValue("minItems", out var mi) && arr.Count < mi!.GetValue<int>()) errors.Add($"{path}: minItems");
            if (obj.TryGetPropertyValue("uniqueItems", out var ui) && ui!.GetValue<bool>()
                && arr.Select(x => x?.ToJsonString()).Distinct(StringComparer.Ordinal).Count() != arr.Count) errors.Add($"{path}: uniqueItems");
            if (obj.TryGetPropertyValue("items", out var items))
                for (var i = 0; i < arr.Count; i++) errors.AddRange(Validate(arr[i], items!, $"{path}[{i}]"));
        }
        if (value is JsonObject o)
        {
            var props = obj["properties"]?.AsObject();
            if (obj.TryGetPropertyValue("required", out var req))
                foreach (var name in req!.AsArray()) if (!o.ContainsKey(name!.GetValue<string>())) errors.Add($"{path}: missing {name}");
            foreach (var (key, child) in o)
            {
                if (props is not null && props.TryGetPropertyValue(key, out var ps)) errors.AddRange(Validate(child, ps!, $"{path}.{key}"));
                else if (obj["additionalProperties"] is JsonValue ap && ap.TryGetValue<bool>(out var allowed) && !allowed) errors.Add($"{path}: unexpected property {key}");
            }
        }
        return errors;
    }

    private static JsonNode ValidDoc() => JsonNode.Parse(CatalogJson.Serialize(ValidCatalog()))!;

    // ---- tests ----

    [Fact]
    public void Schema_is_draft_2020_12()
    {
        Assert.Equal("https://json-schema.org/draft/2020-12/schema", Schema["$schema"]!.GetValue<string>());
    }

    [Fact]
    public void Serialized_valid_catalog_conforms_to_the_schema() => Assert.Empty(Validate(ValidDoc(), Schema));

    [Fact]
    public void Every_operation_kind_conforms_to_the_schema()
    {
        Operation[] ops =
        [
            new SetRegistryValue { Setting = Id("game-mode.auto-mode"), Value = 1 }, Svc("FooHelper", ServiceStartType.Manual),
            new DisableScheduledTask { Task = Id("foo-task"), State = EnabledState.Disabled }, Startup(),
            new RemoveAppPackage { Package = Id("Fake.App_1abc") }, new CleanRegenerableLocation { Location = RegenerableLocation.TempSystem },
            new SetPowerSetting { Setting = PowerSettingKey.ProcessorMinState, Source = PowerSource.Ac, Value = 5 },
        ];
        var doc = JsonNode.Parse(CatalogJson.Serialize(Cat(Entry() with { Operations = ops, Apply = ops })))!;
        Assert.Empty(Validate(doc, Schema));
    }

    [Theory]
    [InlineData("extra-at-root")]
    [InlineData("extra-in-entry")]
    [InlineData("extra-in-op")]
    [InlineData("extra-in-compat")]
    public void Schema_rejects_unknown_fields_everywhere(string where)
    {
        var doc = ValidDoc();
        var target = where switch
        {
            "extra-at-root" => doc.AsObject(),
            "extra-in-entry" => doc["entries"]![0]!.AsObject(),
            "extra-in-op" => doc["entries"]![0]!["apply"]![0]!.AsObject(),
            _ => doc["entries"]![0]!["compatibility"]!.AsObject(),
        };
        target["command"] = "calc.exe";
        Assert.NotEmpty(Validate(doc, Schema));
    }

    [Fact]
    public void Schema_rejects_unknown_operation_type_and_raw_paths_as_targets()
    {
        var doc = ValidDoc();
        doc["entries"]![0]!["apply"]![0]!["op"] = "RunPowerShell";
        Assert.NotEmpty(Validate(doc, Schema));

        var doc2 = ValidDoc();
        doc2["entries"]![0]!["apply"]![0]!["entry"] = "C:\\Windows\\System32\\evil.exe";
        Assert.NotEmpty(Validate(doc2, Schema));
    }

    [Fact]
    public void Schema_rejects_markup_and_missing_required_members()
    {
        var doc = ValidDoc();
        doc["entries"]![0]!["explanation"] = "<b>hi</b>";
        Assert.NotEmpty(Validate(doc, Schema));
        var doc2 = ValidDoc();
        doc2["entries"]![0]!.AsObject().Remove("detect");
        Assert.NotEmpty(Validate(doc2, Schema));
    }

    [Fact]
    public void Every_object_schema_forbids_additional_properties()
    {
        var offenders = new List<string>();
        void Walk(JsonNode? n, string path)
        {
            switch (n)
            {
                case JsonObject o:
                    if (o.ContainsKey("properties") && !(o["additionalProperties"] is JsonValue v && v.TryGetValue<bool>(out var b) && !b)) offenders.Add(path);
                    foreach (var (k, child) in o) Walk(child, path + "/" + k);
                    break;
                case JsonArray a:
                    for (var i = 0; i < a.Count; i++) Walk(a[i], $"{path}[{i}]");
                    break;
            }
        }
        Walk(Schema, "#");
        Assert.Empty(offenders);
    }

    [Fact]
    public void Schema_operation_discriminators_equal_the_code_discriminators()
    {
        var inSchema = Schema["$defs"]!["operation"]!["oneOf"]!.AsArray()
            .Select(r => Schema["$defs"]![r!["$ref"]!.GetValue<string>().Replace("#/$defs/", "", StringComparison.Ordinal)]!["properties"]!["op"]!["const"]!.GetValue<string>())
            .Order(StringComparer.Ordinal).ToList();
        var inCode = typeof(Operation).GetCustomAttributes<JsonDerivedTypeAttribute>().Select(a => (string)a.TypeDiscriminator!).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(inCode, inSchema);
        Assert.Equal(Enum.GetNames<OperationKind>().Order(StringComparer.Ordinal), inSchema);
        // and every derived type in the assembly is registered: no unlisted subclass can exist
        var derived = typeof(Operation).Assembly.GetTypes().Where(t => t != typeof(Operation) && typeof(Operation).IsAssignableFrom(t)).Select(t => t.Name).Order(StringComparer.Ordinal);
        Assert.Equal(inCode, derived);
    }

    [Fact]
    public void Schema_enums_equal_the_code_enums()
    {
        (string Def, Type Type)[] pairs =
        [
            ("tier", typeof(Tier)), ("reversibility", typeof(Reversibility)), ("targetPublisher", typeof(TargetPublisher)), ("oemRole", typeof(OemRole)),
            ("validationStatus", typeof(ValidationStatus)), ("windowsEdition", typeof(WindowsEdition)), ("cpuArchitecture", typeof(CpuArchitecture)),
            ("dependencyCheck", typeof(DependencyCheck)), ("serviceStartType", typeof(ServiceStartType)), ("enabledState", typeof(EnabledState)),
            ("regenerableLocation", typeof(RegenerableLocation)), ("powerSettingKey", typeof(PowerSettingKey)), ("powerSource", typeof(PowerSource)),
            ("networkDnsPreset", typeof(NetworkDnsPreset)), ("msiRemovalScope", typeof(MsiRemovalScope)), ("gpuPreferenceMode", typeof(GpuPreferenceMode)),
            ("targetTemplate", typeof(TargetTemplate)),
        ];
        foreach (var (def, type) in pairs)
        {
            var schemaValues = Schema["$defs"]![def]!["enum"]!.AsArray().Select(x => x!.GetValue<string>()).ToList();
            Assert.Equal(Enum.GetNames(type), schemaValues);
        }
    }

    [Fact]
    public void Schema_properties_equal_model_properties_for_every_object()
    {
        (string Def, Type Type)[] pairs =
        [
            ("entry", typeof(CatalogEntry)), ("profile", typeof(Profile)), ("compatibility", typeof(Compatibility)), ("testedBuild", typeof(TestedBuild)), ("validationRecord", typeof(ValidationRecord)),
            ("setRegistryValue", typeof(SetRegistryValue)), ("setServiceStartType", typeof(SetServiceStartType)), ("disableScheduledTask", typeof(DisableScheduledTask)),
            ("disableStartupEntry", typeof(DisableStartupEntry)), ("removeAppPackage", typeof(RemoveAppPackage)), ("cleanRegenerableLocation", typeof(CleanRegenerableLocation)),
            ("setPowerSetting", typeof(SetPowerSetting)), ("setNetworkDns", typeof(SetNetworkDns)), ("setWindowsOptionalFeature", typeof(SetWindowsOptionalFeature)),
            ("removeProvisionedPackage", typeof(RemoveProvisionedPackage)), ("uninstallMsiProduct", typeof(UninstallMsiProduct)), ("setPerAppGpuPreference", typeof(SetPerAppGpuPreference)),
        ];
        static string Camel(string s) => char.ToLowerInvariant(s[0]) + s[1..];
        foreach (var (def, type) in pairs)
        {
            var fromSchema = Schema["$defs"]![def]!["properties"]!.AsObject().Select(kv => kv.Key).Where(k => k != "op").Order(StringComparer.Ordinal).ToList();
            var fromCode = type.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly).Select(p => Camel(p.Name)).Order(StringComparer.Ordinal).ToList();
            Assert.Equal(fromCode, fromSchema);
        }
        var rootSchema = Schema["properties"]!.AsObject().Select(kv => kv.Key).Order(StringComparer.Ordinal);
        Assert.Equal(typeof(Catalog).GetProperties().Select(p => Camel(p.Name)).Order(StringComparer.Ordinal), rootSchema);
        // required-in-code (the 'required' keyword) equals required-in-schema
        var required = typeof(CatalogEntry).GetProperties().Where(p => p.GetCustomAttribute<System.Runtime.CompilerServices.RequiredMemberAttribute>() is not null).Select(p => Camel(p.Name)).Order(StringComparer.Ordinal);
        Assert.Equal(required, Schema["$defs"]!["entry"]!["required"]!.AsArray().Select(x => x!.GetValue<string>()).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Schema_patterns_end_at_end_of_input_in_both_regex_engines()
    {
        // '$' matches before a trailing newline in .NET; the lookahead below is end-of-input in .NET and in ECMA-262 (where \z does not exist)
        var patterns = new List<string>();
        void Walk(JsonNode? n)
        {
            switch (n)
            {
                case JsonObject o:
                    foreach (var (k, child) in o)
                    {
                        if (k == "pattern" && child is JsonValue v) patterns.Add(v.GetValue<string>());
                        else Walk(child);
                    }
                    break;
                case JsonArray a:
                    foreach (var x in a) Walk(x);
                    break;
            }
        }
        Walk(Schema);
        Assert.True(patterns.Count >= 5);
        Assert.All(patterns, pt => { Assert.EndsWith(@"(?![\s\S])", pt, StringComparison.Ordinal); Assert.DoesNotContain("$", pt, StringComparison.Ordinal); });
    }

    public static TheoryData<string> Tails => new() { "\n", "\r", "\u2028" };

    [Theory]
    [MemberData(nameof(Tails))]
    public void Schema_rejects_a_trailing_line_terminator_on_every_pattern(string tail)
    {
        var d1 = ValidDoc(); d1["entries"]![0]!["id"] = d1["entries"]![0]!["id"]!.GetValue<string>() + tail; Assert.NotEmpty(Validate(d1, Schema));
        var d2 = ValidDoc(); d2["entries"]![0]!["apply"]![0]!["entry"] = "foo-helper" + tail; Assert.NotEmpty(Validate(d2, Schema));
        var d3 = ValidDoc(); d3["minEngineVersion"] = "1.0.0" + tail; Assert.NotEmpty(Validate(d3, Schema));
        var d4 = ValidDoc(); d4["entries"]![0]!["compatibility"]!["featureVersions"]![0] = "11-24H2" + tail; Assert.NotEmpty(Validate(d4, Schema));
    }

    [Fact]
    public void Schema_forbids_duplicate_compatibility_items()
    {
        foreach (var key in new[] { "featureVersions", "editions", "architectures" })
        {
            Assert.True(Schema["$defs"]!["compatibility"]!["properties"]![key]!["uniqueItems"]!.GetValue<bool>(), key);
            var doc = ValidDoc();
            var arr = doc["entries"]![0]!["compatibility"]![key]!.AsArray();
            arr.Add(JsonNode.Parse(arr[0]!.ToJsonString()));
            Assert.NotEmpty(Validate(doc, Schema));
        }
    }

    [Fact]
    public void Schema_required_members_equal_the_model_required_members_for_every_object()
    {
        (string Def, Type Type, string[] Extra)[] pairs =
        [
            ("entry", typeof(CatalogEntry), []), ("profile", typeof(Profile), []), ("compatibility", typeof(Compatibility), []), ("testedBuild", typeof(TestedBuild), []),
            ("validationRecord", typeof(ValidationRecord), []), ("setRegistryValue", typeof(SetRegistryValue), ["op"]),
            ("setServiceStartType", typeof(SetServiceStartType), ["op"]), ("disableScheduledTask", typeof(DisableScheduledTask), ["op"]),
            ("disableStartupEntry", typeof(DisableStartupEntry), ["op"]), ("removeAppPackage", typeof(RemoveAppPackage), ["op"]),
            ("cleanRegenerableLocation", typeof(CleanRegenerableLocation), ["op"]), ("setPowerSetting", typeof(SetPowerSetting), ["op"]),
            ("setNetworkDns", typeof(SetNetworkDns), ["op"]), ("setWindowsOptionalFeature", typeof(SetWindowsOptionalFeature), ["op"]),
            ("removeProvisionedPackage", typeof(RemoveProvisionedPackage), ["op"]), ("uninstallMsiProduct", typeof(UninstallMsiProduct), ["op"]),
            ("setPerAppGpuPreference", typeof(SetPerAppGpuPreference), ["op"]),
        ];
        static string Camel(string x) => char.ToLowerInvariant(x[0]) + x[1..];
        static IEnumerable<string> Required(Type t) => t.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
            .Where(p => p.GetCustomAttribute<System.Runtime.CompilerServices.RequiredMemberAttribute>() is not null).Select(p => Camel(p.Name));
        foreach (var (def, type, extra) in pairs)
            Assert.Equal(Required(type).Concat(extra).Order(StringComparer.Ordinal), Schema["$defs"]![def]!["required"]!.AsArray().Select(x => x!.GetValue<string>()).Order(StringComparer.Ordinal));
        Assert.Equal(Required(typeof(Catalog)).Order(StringComparer.Ordinal), Schema["required"]!.AsArray().Select(x => x!.GetValue<string>()).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Schema_plain_text_pattern_agrees_with_the_linter_for_every_BMP_character()
    {
        // linter (the gate) and schema pattern must classify every UTF-16 code unit identically; astral characters are rejected by the
        // linter because they are surrogate pairs, and by the .NET regex for the same reason (ECMA-262 'u' mode would be looser).
        var pattern = new Regex(Schema["$defs"]!["plainText"]!["pattern"]!.GetValue<string>(), RegexOptions.CultureInvariant);
        var entry = Entry();
        var mismatches = new List<int>();
        for (var i = 0; i <= 0xFFFF; i++)
        {
            var text = "x" + (char)i + "x";
            var linterAllows = !Has(CatalogLinter.Lint(Cat(entry with { Explanation = text })), "CAT-TEXT-MARKUP");
            if (linterAllows != pattern.IsMatch(text)) mismatches.Add(i);
        }
        Assert.Empty(mismatches);
    }

    [Fact]
    public void Schema_text_limits_match_the_linter()
    {
        Assert.Equal(80, Schema["$defs"]!["entry"]!["properties"]!["title"]!["maxLength"]!.GetValue<int>());
        Assert.Equal(600, Schema["$defs"]!["entry"]!["properties"]!["explanation"]!["maxLength"]!.GetValue<int>());
        Assert.Equal(EngineTargetId.MaxLength, Schema["$defs"]!["targetId"]!["maxLength"]!.GetValue<int>());
        Assert.Equal(CatalogSchema.CurrentVersion, Schema["properties"]!["schemaVersion"]!["const"]!.GetValue<int>());
    }
}
