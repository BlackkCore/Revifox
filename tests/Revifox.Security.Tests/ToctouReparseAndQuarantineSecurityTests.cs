using System.Diagnostics;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Windows;
using Revifox.Quarantine;
using Revifox.Quarantine.Windows;
using Revifox.Windows.Security;

namespace Revifox.Security.Tests;

/// <summary>
/// Spec §21 — Race conditions / TOCTOU (T7), symlinks/junctions/reparse points (T5), quarantine &amp; restore (T14),
/// and privacy / active-content neutralization (T15, T17).
/// </summary>
public sealed class ToctouReparseAndQuarantineSecurityTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-sec-toctou-" + Guid.NewGuid().ToString("N"));

    public ToctouReparseAndQuarantineSecurityTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try
        {
            // Remove any junctions first so Directory.Delete does not choke.
            if (Directory.Exists(_tempRoot))
            {
                foreach (var d in Directory.EnumerateDirectories(_tempRoot, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0)
                            Directory.Delete(d, recursive: false);
                    }
                    catch (IOException) { }
                }
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static bool TryCreateJunction(string linkPath, string targetPath)
    {
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/c mklink /J \"{linkPath}\" \"{targetPath}\"",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        });
        proc?.WaitForExit(5000);
        return proc is { ExitCode: 0 } && Directory.Exists(linkPath);
    }

    [Fact]
    public void Toctou_target_value_or_fingerprint_swap_aborts_apply_without_mutating_world()
    {
        var adapter = new FakeSystemAdapter();
        var op = new SetServiceStartType { Service = new EngineTargetId("thirdparty-updater"), StartType = ServiceStartType.Disabled };
        adapter.SeedService("thirdparty-updater", ServiceStartType.Automatic, image: "img:v1");

        var detected = adapter.Detect(op);

        // Race: another process swaps the service binary/fingerprint between detect and apply.
        adapter.SeedService("thirdparty-updater", ServiceStartType.Automatic, image: "img:swapped");

        var outcome = adapter.Apply(op, MutationPrecondition.Expecting(detected));
        Assert.Equal(AdapterOutcome.PreconditionFailed, outcome.Outcome);
        Assert.Equal(Vocabulary.Start(ServiceStartType.Automatic), adapter.Detect(op).Value);

        // Race: organizational policy takes over the setting between detect and apply.
        var regOp = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        adapter.SeedRegistry("visual-effects.transparency", 1, fingerprint: "policy:none");
        var regDetected = adapter.Detect(regOp);
        adapter.MarkPolicyControlled(OperationKind.SetRegistryValue, "visual-effects.transparency");

        var policyOutcome = adapter.Apply(regOp, MutationPrecondition.Expecting(regDetected));
        Assert.Equal(AdapterOutcome.PreconditionFailed, policyOutcome.Outcome);
        Assert.Equal(Vocabulary.Dword(1), adapter.Detect(regOp).Value);
    }

    [Fact]
    public void Regenerable_cleanup_refuses_directory_junction_and_preserves_outside_sentinel_files()
    {
        var cleanRoot = Path.Combine(_tempRoot, "clean-root");
        var outsideSentinelDir = Path.Combine(_tempRoot, "outside-system32-sim");
        Directory.CreateDirectory(cleanRoot);
        Directory.CreateDirectory(outsideSentinelDir);

        var normalFile = Path.Combine(cleanRoot, "temp-junk.tmp");
        File.WriteAllText(normalFile, "safe to delete");

        var sentinelFile = Path.Combine(outsideSentinelDir, "critical.dll");
        File.WriteAllText(sentinelFile, "MUST NEVER BE DELETED");

        var junctionPath = Path.Combine(cleanRoot, "evil-junction");
        Assert.True(TryCreateJunction(junctionPath, outsideSentinelDir));

        var store = new WindowsRegenerableCleanStore(
            resolver: loc => loc == RegenerableLocation.TempSystem ? cleanRoot : null,
            wuPendingCheck: () => false);

        var result = store.Clean(RegenerableLocation.TempSystem);
        Assert.True(result.Succeeded);
        Assert.Equal(1, result.FilesDeleted);
        Assert.True(result.ReparsePointsSkipped >= 1);
        Assert.False(File.Exists(normalFile));
        Assert.True(File.Exists(sentinelFile), "Sentinel file outside root through junction MUST remain untouched.");
        Assert.Equal("MUST NEVER BE DELETED", File.ReadAllText(sentinelFile));
    }

    [Fact]
    public void AdminDataDirectory_and_DirectoryAclGuard_refuse_junction_root()
    {
        var realTarget = Path.Combine(_tempRoot, "real-dir");
        var junctionRoot = Path.Combine(_tempRoot, "junction-engine");
        Directory.CreateDirectory(realTarget);
        Assert.True(TryCreateJunction(junctionRoot, realTarget));

        var audit = DirectoryAclGuard.VerifyNoReparsePointsInPath(junctionRoot);
        Assert.False(audit.IsCompliant);

        var adminDir = new AdminDataDirectory(junctionRoot, enforceAdminAcl: false);
        Assert.Throws<UnauthorizedAccessException>(() => adminDir.GetFilePath("journal.db"));
    }

    [Fact]
    public void Real_ntfs_quarantine_refuses_junction_restore_existing_overwrite_and_manifest_tampering()
    {
        var quarantineRoot = Path.Combine(_tempRoot, "q-store");
        var sourceDir = Path.Combine(_tempRoot, "user-docs");
        var outsideDir = Path.Combine(_tempRoot, "outside-target");
        Directory.CreateDirectory(sourceDir);
        Directory.CreateDirectory(outsideDir);

        var sourceFile = Path.Combine(sourceDir, "notes.txt");
        File.WriteAllText(sourceFile, "important user document");

        var fs = new WindowsFileSystem();
        var store = new QuarantineStore(fs, quarantineRoot);

        var move = store.Quarantine(sourceFile);
        Assert.Equal(QuarantineOutcome.Quarantined, move.Outcome);
        Assert.False(File.Exists(sourceFile));

        // 1. Overwrite refusal: a new file now occupies the original path -> Restore refuses without overwriting.
        File.WriteAllText(sourceFile, "newer user document");
        var conflictRestore = store.Restore(move.Entry!.Id);
        Assert.Equal(RestoreOutcome.RefusedTargetExists, conflictRestore.Outcome);
        Assert.Equal("newer user document", File.ReadAllText(sourceFile));
        File.Delete(sourceFile);

        // 2. Junction redirect refusal: replace sourceDir with a junction pointing elsewhere -> Restore refuses!
        Directory.Delete(sourceDir);
        Assert.True(TryCreateJunction(sourceDir, outsideDir));

        var junctionRestore = store.Restore(move.Entry!.Id);
        Assert.Equal(RestoreOutcome.RefusedReparsePoint, junctionRestore.Outcome);
        Assert.False(File.Exists(Path.Combine(outsideDir, "notes.txt")));

        // 3. Manifest tampering detection: flip a byte in the latest generation manifest -> Restore/Quarantine fail closed.
        var manifestFile = Directory.EnumerateFiles(quarantineRoot, "manifest.*.json").OrderBy(f => f, StringComparer.Ordinal).Last();
        var raw = File.ReadAllText(manifestFile);
        File.WriteAllText(manifestFile, raw.Replace("notes.txt", "tampr.txt", StringComparison.Ordinal));
        var tamperedRestore = store.Restore(move.Entry!.Id);
        Assert.Equal(RestoreOutcome.RefusedManifestTampered, tamperedRestore.Outcome);
    }

    [Fact]
    public void Privacy_sanitization_and_catalog_plain_text_neutralize_pii_and_active_content()
    {
        // T15/T16: UNC user paths, local profile paths, other users, and SIDs are redacted.
        var raw = @"\\WORKSTATION\c$\Users\Alice\AppData\tool.exe --user='C:\Users\Bob\file' S-1-5-21-111-222-333-1001";
        var sanitized = PathPrivacy.Sanitize(raw, @"C:\Users\Bob");
        Assert.DoesNotContain("Alice", sanitized, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Bob", sanitized, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-5-21-111", sanitized, StringComparison.OrdinalIgnoreCase);

        // T17: active content (HTML / script / URI schemes) in catalog text is rejected by CatalogLinter.
        var regOp = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        var xssEntry = new CatalogEntry
        {
            Id = "xss-test-entry",
            Title = "<script>alert(1)</script>",
            Explanation = "Click https://evil.example/payload to fix your PC.",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.Microsoft,
            OemRole = OemRole.None,
            DependencyChecks = [],
            TestedOn = [],
            Operations = [regOp],
            Detect = [regOp],
            Apply = [regOp],
            Verify = [regOp],
            Undo = [new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 }],
            Compatibility = new Compatibility
            {
                FeatureVersions = ["11-26H2"],
                Editions = [WindowsEdition.Pro],
                Architectures = [CpuArchitecture.X64],
            },
            Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.FakeTested }],
        };
        var lint = CatalogLinter.Lint(new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = 1,
            Entries = [xssEntry],
        });
        Assert.Contains(lint, f => f.Severity == LintSeverity.Error);
    }
}
