using static Revifox.Catalog.Tests.Fx;

namespace Revifox.Catalog.Tests;

public class DenyListTests
{
    private static IReadOnlyList<LintFinding> LintOp(Operation op) => LintOne(WithOps(Entry(), op));

    private static bool Weakens(Operation op) => Has(LintOp(op), "CAT-SECURITY-WEAKENING", LintSeverity.Error);

    public static TheoryData<string, string> SecurityServices => new()
    {
        { "WinDefend", SecurityDenyList.Defender }, { "WdNisSvc", SecurityDenyList.Defender }, { "WdNisDrv", SecurityDenyList.Defender },
        { "WdFilter", SecurityDenyList.Defender }, { "WdBoot", SecurityDenyList.Defender }, { "Sense", SecurityDenyList.Defender },
        { "SecurityHealthService", SecurityDenyList.Defender }, { "wscsvc", SecurityDenyList.Defender },
        { "mpssvc", SecurityDenyList.Firewall }, { "BFE", SecurityDenyList.Firewall }, { "MpsDrv", SecurityDenyList.Firewall },
        { "BDESVC", SecurityDenyList.BitLocker },
    };

    [Theory]
    [MemberData(nameof(SecurityServices))]
    public void Security_services_are_denied_for_any_start_type(string service, string category)
    {
        foreach (var t in Enum.GetValues<ServiceStartType>())
            Assert.True(Weakens(Svc(service, t)), $"{service} {t}");
        Assert.True(SecurityDenyList.TryMatchIdentifier(service, out var c));
        Assert.Equal(category, c);
    }

    [Theory]
    [InlineData("wuauserv")]
    [InlineData("UsoSvc")]
    [InlineData("WaaSMedicSvc")]
    [InlineData("TrustedInstaller")]
    public void Update_services_are_denied_for_any_start_type(string service)
    {
        foreach (var t in Enum.GetValues<ServiceStartType>())
            Assert.True(Weakens(Svc(service, t)), $"{service} {t}");
    }

    [Theory]
    // registry value names / policy-style identifiers an author might smuggle in as a "setting"
    [InlineData("EnableLUA", SecurityDenyList.Uac)]
    [InlineData("ConsentPromptBehaviorAdmin", SecurityDenyList.Uac)]
    [InlineData("PromptOnSecureDesktop", SecurityDenyList.Uac)]
    [InlineData("FilterAdministratorToken", SecurityDenyList.Uac)]
    [InlineData("uac", SecurityDenyList.Uac)]
    [InlineData("DisableRealtimeMonitoring", SecurityDenyList.Defender)]
    [InlineData("DisableAntiSpyware", SecurityDenyList.Defender)]
    [InlineData("realtime-protection.enabled", SecurityDenyList.Defender)]
    [InlineData("TamperProtection", SecurityDenyList.Defender)]
    [InlineData("EnableSmartScreen", SecurityDenyList.SmartScreen)]
    [InlineData("smartscreen.enabled", SecurityDenyList.SmartScreen)]
    [InlineData("EnableFirewall", SecurityDenyList.Firewall)]
    [InlineData("firewall.policy", SecurityDenyList.Firewall)]
    [InlineData("bitlocker.fve-block", SecurityDenyList.BitLocker)]
    [InlineData("MitigationOptions", SecurityDenyList.ExploitProtection)]
    [InlineData("exploit-protection.dep", SecurityDenyList.ExploitProtection)]
    [InlineData("memory-integrity", SecurityDenyList.ExploitProtection)]
    [InlineData("NoAutoUpdate", SecurityDenyList.WindowsUpdate)]
    [InlineData("AUOptions", SecurityDenyList.WindowsUpdate)]
    [InlineData("DisableWindowsUpdateAccess", SecurityDenyList.WindowsUpdate)]
    public void Registry_settings_for_protections_are_denied_with_the_right_category(string setting, string category)
    {
        Assert.True(Weakens(new SetRegistryValue { Setting = Id(setting), Value = 0 }));
        Assert.True(SecurityDenyList.TryMatchIdentifier(setting, out var c));
        Assert.Equal(category, c);
    }

    [Theory]
    [InlineData("Microsoft-Windows-Defender-Scheduled-Scan")]
    [InlineData("WindowsDefenderCacheMaintenance")]
    [InlineData("Microsoft.Windows.UpdateOrchestrator.Schedule-Scan")]
    [InlineData("WindowsUpdate-Scheduled-Start")]
    [InlineData("BitLocker-MDM-Encrypt")]
    [InlineData("SmartScreenSpecific")]
    public void Scheduled_tasks_and_startup_entries_for_protections_are_denied(string id)
    {
        Assert.True(Weakens(new DisableScheduledTask { Task = Id(id), State = EnabledState.Disabled }));
        Assert.True(Weakens(new DisableStartupEntry { Entry = Id(id), State = EnabledState.Disabled }));
    }

    [Theory]
    [InlineData("SecurityHealth")]
    [InlineData("Microsoft.SecHealthUI_8wekyb3d8bbwe")]
    [InlineData("Microsoft.Windows.Defender")]
    public void Removing_the_windows_security_app_or_its_startup_entry_is_denied(string id)
    {
        Assert.True(Weakens(new RemoveAppPackage { Package = Id(id) }));
        Assert.True(Weakens(new DisableStartupEntry { Entry = Id(id), State = EnabledState.Disabled }));
    }

    [Theory]
    [InlineData("Win-Defend")]
    [InlineData("WIN_DEFEND")]
    [InlineData("win.defend")]
    [InlineData("Enable-LUA")]
    public void Matching_is_normalized_so_punctuation_and_case_do_not_evade(string id) =>
        Assert.True(Weakens(Svc(id, ServiceStartType.Manual)));

    [Fact]
    public void Short_names_match_only_as_the_whole_identifier()
    {
        Assert.True(Weakens(Svc("bfe", ServiceStartType.Manual)));
        Assert.False(Weakens(Svc("bfe-helper", ServiceStartType.Manual)));
        Assert.False(Weakens(Svc("sensor-service", ServiceStartType.Manual)));
        Assert.False(Weakens(Svc("uac-theme-helper", ServiceStartType.Manual)));
    }

    [Fact]
    public void Denied_targets_are_caught_in_every_step_including_undo_and_detect()
    {
        var bad = new SetRegistryValue { Setting = Id("EnableLUA"), Value = 0 };
        var good = Startup();
        foreach (var make in new Func<CatalogEntry, CatalogEntry>[]
        {
            e => e with { Operations = [good, bad], Undo = [Startup(s: EnabledState.Enabled), bad] },
            e => e with { Operations = [good, bad], Detect = [good, bad] },
            e => e with { Operations = [good, bad], Verify = [good, bad] },
            e => e with { Operations = [good, bad], Apply = [good, bad] },
        })
            Assert.True(Has(LintOne(make(Entry())), "CAT-SECURITY-WEAKENING", LintSeverity.Error));
    }

    [Fact]
    public void Ordinary_targets_are_not_denied()
    {
        Assert.False(Weakens(Svc("FooHelper", ServiceStartType.Disabled)));
        Assert.False(Weakens(Startup("foo-helper")));
        Assert.False(Weakens(new DisableScheduledTask { Task = Id("foo-nightly-task"), State = EnabledState.Disabled }));
        Assert.False(Weakens(new RemoveAppPackage { Package = Id("Fake.TrialApp_1abc2def3ghij") }));
        Assert.False(Weakens(new CleanRegenerableLocation { Location = RegenerableLocation.WuDownloadCache }));
        Assert.False(Weakens(new SetPowerSetting { Setting = PowerSettingKey.SleepTimeoutSeconds, Source = PowerSource.Ac, Value = 300 }));
    }

    [Fact]
    public void Deny_list_covers_every_required_protection_category()
    {
        string[] required = [SecurityDenyList.Defender, SecurityDenyList.Firewall, SecurityDenyList.Uac, SecurityDenyList.SmartScreen,
            SecurityDenyList.BitLocker, SecurityDenyList.ExploitProtection, SecurityDenyList.WindowsUpdate];
        Assert.Equal(required.Order(StringComparer.Ordinal), SecurityDenyList.Categories.Order(StringComparer.Ordinal));
        foreach (var cat in required)
            Assert.Contains(SecurityDenyList.Rules, r => r.Category == cat);
        Assert.All(SecurityDenyList.Rules, r => Assert.Equal(SecurityDenyList.Normalize(r.Token), r.Token)); // rules are stored normalized
    }

    [Fact]
    public void No_allow_listed_registry_setting_matches_the_deny_list_and_each_is_accepted_at_its_bounds()
    {
        Assert.NotEmpty(EngineSettings.RegistrySettingKeys);
        foreach (var key in EngineSettings.RegistrySettingKeys)
        {
            Assert.False(SecurityDenyList.TryMatchIdentifier(key, out _), key);
            Assert.True(Id(key).IsValid, key);
            Assert.True(EngineSettings.TryGetRegistryRange(Id(key), out var r));
            Assert.Empty(LintOp(new SetRegistryValue { Setting = Id(key), Value = r.Min }));
            Assert.Empty(LintOp(new SetRegistryValue { Setting = Id(key), Value = r.Max }));
        }
    }

    [Fact]
    public void Registry_keys_are_case_sensitive_so_look_alikes_are_not_allow_listed() =>
        Assert.True(Has(LintOp(new SetRegistryValue { Setting = Id("Visual-Effects.Animate-Windows"), Value = 0 }), "CAT-REGISTRY-NOT-ALLOWLISTED"));
}
