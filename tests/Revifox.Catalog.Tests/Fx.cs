namespace Revifox.Catalog.Tests;

/// <summary>Fake, anonymous test data builders. Nothing here names a real vendor's private product.</summary>
internal static class Fx
{
    public static EngineTargetId Id(string v) => new(v);

    public static DisableStartupEntry Startup(string id = "foo-helper", EnabledState s = EnabledState.Disabled) => new() { Entry = Id(id), State = s };

    public static CatalogEntry Entry(string id = "disable-foo-helper-startup") => new()
    {
        Id = id,
        Title = "Stop the Foo helper from starting with Windows",
        Explanation = "The Foo helper checks for new versions every time you sign in. Turning it off does not remove Foo and you can turn it back on at any time.",
        Tier = Tier.Safe,
        Reversibility = Reversibility.Reversible,
        TargetPublisher = TargetPublisher.ThirdParty,
        OemRole = OemRole.None,
        Compatibility = new Compatibility
        {
            FeatureVersions = ["11-24H2", "11-26H2"],
            Editions = [WindowsEdition.Home, WindowsEdition.Pro],
            Architectures = [CpuArchitecture.X64],
        },
        DependencyChecks = [],
        TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }],
        Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Pro] }],
        Operations = [Startup(), Startup(s: EnabledState.Enabled)],
        Detect = [Startup()],
        Apply = [Startup()],
        Verify = [Startup()],
        Undo = [Startup(s: EnabledState.Enabled)],
    };

    /// <summary>A valid NeedsOk entry on a (fake) Microsoft-owned service with its dependency check.</summary>
    public static CatalogEntry SpoolerEntry(string id = "disable-print-spooler") => Entry(id) with
    {
        Title = "Turn off the Print Spooler",
        Explanation = "Only offered when no printer is installed. Printing stops working until it is turned on again.",
        Tier = Tier.NeedsOk,
        TargetPublisher = TargetPublisher.Microsoft,
        DependencyChecks = [DependencyCheck.PrintersInstalled],
        Operations = [Svc("Spooler", ServiceStartType.Manual), Svc("Spooler", ServiceStartType.Automatic)],
        Detect = [Svc("Spooler", ServiceStartType.Manual)],
        Apply = [Svc("Spooler", ServiceStartType.Manual)],
        Verify = [Svc("Spooler", ServiceStartType.Manual)],
        Undo = [Svc("Spooler", ServiceStartType.Automatic)],
    };

    public static SetServiceStartType Svc(string name, ServiceStartType t) => new() { Service = Id(name), StartType = t };

    public static Catalog Cat(params CatalogEntry[] entries) => new()
    {
        SchemaVersion = CatalogSchema.CurrentVersion,
        MinEngineVersion = "1.0.0",
        Version = 7,
        Entries = entries,
    };

    public static Catalog ValidCatalog() => Cat(Entry(), SpoolerEntry());

    /// <summary>
    /// Entry whose every step is replaced by the given operation list (declared surface included). NeedsOk + PartlyReversible
    /// because a Safe entry must be Reversible (or purely regenerable cleanup); tests of Safe-tier rules set Tier explicitly.
    /// </summary>
    public static CatalogEntry WithOps(CatalogEntry e, params Operation[] ops) =>
        e with { Operations = ops, Detect = ops, Apply = ops, Verify = ops, Undo = null, Reversibility = Reversibility.PartlyReversible, Tier = Tier.NeedsOk };

    /// <summary>A complete, consistent entry changing one service: operations declare both directions, undo is the inverse.</summary>
    public static CatalogEntry SvcEntry(string service, ServiceStartType apply, ServiceStartType undo, Tier tier = Tier.NeedsOk) => Entry("svc-entry") with
    {
        Tier = tier,
        Operations = [Svc(service, apply), Svc(service, undo)],
        Detect = [Svc(service, apply)],
        Apply = [Svc(service, apply)],
        Verify = [Svc(service, apply)],
        Undo = [Svc(service, undo)],
    };

    public static IReadOnlyList<LintFinding> LintOne(CatalogEntry e) => CatalogLinter.Lint(Cat(e));

    public static bool Has(IEnumerable<LintFinding> f, string code, LintSeverity? sev = null) =>
        f.Any(x => x.Code == code && (sev is null || x.Severity == sev));
}
