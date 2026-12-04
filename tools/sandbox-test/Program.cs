using System.Globalization;
using System.Text;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Windows;

namespace Revifox.SandboxTest;

internal sealed class LocalEngineDataDirectory(string root) : IEngineDataDirectory
{
    public string Root { get; } = root;

    public string GetFilePath(string fileName)
    {
        Directory.CreateDirectory(Root);
        return Path.Combine(Root, fileName);
    }
}

internal static class Program
{
    private const string ConfirmPhrase = "RUN-REAL-TEST";
    private const string RelativeLabFixturePath = @"fixtures\disable-transparency-effects.sandbox-lab.json";

    public static int Main(string[] args)
    {
        // Threat model T18: no non-interactive command-line apply flags.
        if (args.Length > 0)
        {
            Console.Error.WriteLine("Revifox.SandboxTest accepts no command-line arguments. It always starts in dry-run mode and requires interactive confirmation.");
            return 2;
        }

        // Enforce Windows Sandbox boundary BEFORE any journal write, Desktop file write, or registry write.
        var boundary = SandboxBoundaryGuard.Evaluate();
        if (!boundary.IsInsideWindowsSandbox)
        {
            Console.Error.WriteLine("======================================================================");
            Console.Error.WriteLine("REFUSED: Revifox.SandboxTest may run ONLY inside Windows Sandbox.");
            Console.Error.WriteLine("======================================================================");
            Console.Error.WriteLine($"  TokenAccountIsWdag:    {boundary.TokenAccountIsWdag}");
            Console.Error.WriteLine($"  ContainerTypePresent:  {boundary.ContainerTypePresent}");
            Console.Error.WriteLine($"  CExecSvcPresent:       {boundary.CExecSvcPresent}");
            Console.Error.WriteLine($"  SandboxMountPathMatch: {boundary.SandboxMountPathMatch}");
            Console.Error.WriteLine("Failed boundary checks:");
            foreach (var reason in boundary.FailedChecks)
                Console.Error.WriteLine("  - " + reason);
            Console.Error.WriteLine("Zero registry writes, zero journal writes, and zero Desktop files were performed.");
            return 4;
        }

        var log = new StringBuilder();
        void Emit(string line = "")
        {
            var safe = PathPrivacy.Sanitize(line);
            Console.WriteLine(safe);
            log.AppendLine(safe);
        }

        var runStamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        var journalRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Revifox-M6-SandboxTest",
            "run-" + runStamp);
        var evidenceDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            "Revifox-M6-Evidence");
        var evidencePath = Path.Combine(evidenceDir, "m6-first-test-evidence.txt");

        try
        {
            Emit("======================================================================");
            Emit("Revifox — M6 Single-Entry Sandbox Validation (DRY-RUN BY DEFAULT)");
            Emit("======================================================================");
            Emit($"Timestamp (UTC): {DateTimeOffset.UtcNow:O}");
            Emit($"App version:     {typeof(Program).Assembly.GetName().Version}");
            Emit($"Sandbox Guard:   PASS (TokenAccountIsWdag={boundary.TokenAccountIsWdag}, ContainerType={boundary.ContainerTypeValue}, CExecSvc={boundary.CExecSvcPresent}, MountMatch={boundary.SandboxMountPathMatch})");
            Emit();

            // 1. Load & lint the single approved 24H2 Sandbox lab fixture from the read-only build folder.
            //    The normal repo catalog (catalog/entries/disable-transparency-effects.json) stays 11-26H2 only.
            var catalogPath = Path.Combine(AppContext.BaseDirectory, RelativeLabFixturePath);
            if (!File.Exists(catalogPath))
            {
                Emit($"ERROR: Sandbox lab fixture file not found next to executable ({RelativeLabFixturePath}).");
                SaveEvidence(evidenceDir, evidencePath, log);
                WaitBeforeExit();
                return 1;
            }

            var catalog = CatalogJson.Deserialize(File.ReadAllText(catalogPath));
            var lint = CatalogLinter.Lint(catalog);
            if (CatalogLinter.HasErrors(lint))
            {
                Emit("ERROR: Catalog entry failed CatalogLinter:");
                foreach (var f in lint) Emit($"  [{f.Severity}] {f.Code}: {f.Message}");
                SaveEvidence(evidenceDir, evidencePath, log);
                WaitBeforeExit();
                return 1;
            }

            var entry = catalog.Entries.Single();
            if (!string.Equals(entry.Id, SandboxSingleEntryValidation.AllowedEntryId, StringComparison.Ordinal))
            {
                Emit($"REFUSED: Sandbox-only validation is restricted to '{SandboxSingleEntryValidation.AllowedEntryId}'; found '{entry.Id}'.");
                SaveEvidence(evidenceDir, evidencePath, log);
                WaitBeforeExit();
                return 1;
            }
            var applyOp = (SetRegistryValue)entry.Apply.Single();

            // 2. Read real environment facts (M2 readers, read-only).
            var env = WindowsPcEnvironment.Read();
            var adapter = new WindowsSystemAdapter();
            var preflight = new Preflight(new WindowsFreeSpaceProbe(journalRoot), new WindowsBatteryProbe());

            Emit("1. ENVIRONMENT & CATALOG FACTS");
            Emit($"  OS Build:           {(env.Os is null ? "<unreadable>" : $"{env.Os.Build}.{env.Os.Ubr}")}");
            Emit($"  DisplayVersion:     {(env.Os is null ? "<unreadable>" : env.Os.DisplayVersion)}");
            Emit($"  Derived FeatureVer: {(string.IsNullOrEmpty(env.FeatureVersion) ? "<unknown>" : env.FeatureVersion)}");
            Emit($"  Edition:            {(env.Os is null ? "<unreadable>" : $"{env.Os.Edition} -> {env.Profile.Edition?.ToString() ?? "Unknown"}")}");
            Emit($"  Architecture:       {(env.Os is null ? "<unreadable>" : $"{env.Os.Architecture} -> {env.Profile.Architecture?.ToString() ?? "Unknown"}")}");
            Emit($"  Managed PC State:   {env.Profile.ManagedState} (banner={env.Profile.ManagedBanner})");
            Emit($"  Catalog Source:     LAB FIXTURE ONLY ({RelativeLabFixturePath}; normal catalog unchanged, 26H2 acceptance pending)");
            Emit($"  Catalog Entry:      {entry.Id} (Tier={entry.Tier}, Reversibility={entry.Reversibility})");
            Emit($"  Entry Validation:   {ExecutionGate.StatusFor(entry, env.FeatureVersion, env.Profile.Edition)} for {env.FeatureVersion} (normal gate minimum: {ExecutionGate.MinimumStatus})");
            Emit();

            // 3. Record original state (read-only Detect).
            Emit("2. ORIGINAL STATE (READ-ONLY DETECT)");
            var enumerated = adapter.Find(OperationKind.SetRegistryValue, applyOp.Setting.Value);
            StateSnapshot originalBefore;
            try
            {
                originalBefore = adapter.Detect(applyOp);
                Emit($"  Enumerated:         {(enumerated is null ? "no" : $"yes (PublisherIsMicrosoft={enumerated.PublisherIsMicrosoft}, PolicyControlled={enumerated.PolicyControlled})")}");
                Emit($"  Original Snapshot:  {originalBefore.Serialize()}");
            }
            catch (Exception ex)
            {
                Emit($"  Detect failed:      {ex.Message}");
                SaveEvidence(evidenceDir, evidencePath, log);
                WaitBeforeExit();
                return 1;
            }
            Emit();

            // 4. Dry-run preview through the normal Executor (DryRun = true, ExplicitOptIn = false).
            Emit("3. DRY-RUN PREVIEW (DEFAULT MODE — NOTHING CHANGED)");
            var dataDir = new LocalEngineDataDirectory(journalRoot);
            using var journal = ChangeJournal.Open(dataDir);
            var executor = new Executor(journal, adapter, adapter, preflight);
            var approved = new HashSet<string>(StringComparer.Ordinal) { entry.Id };

            var dryReport = executor.Execute("m6-dryrun", [entry], new ExecutionOptions
            {
                FeatureVersion = string.IsNullOrEmpty(env.FeatureVersion) ? "unknown" : env.FeatureVersion,
                Pc = env.Profile,
                DryRun = true,
                ExplicitOptIn = false,
                ApprovedEntryIds = approved,
            });

            Emit($"  DryRun:             {dryReport.DryRun} ({dryReport.ModeReason})");
            if (dryReport.PreflightIssues.Count > 0)
                Emit($"  Preflight Issues:   {string.Join("; ", dryReport.PreflightIssues)}");
            foreach (var er in dryReport.Entries)
            {
                Emit($"  Entry {er.EntryId}: {er.Disposition} (DiagnosisOnly={er.DiagnosisOnly}) — {er.Reason}");
                foreach (var c in er.Changes)
                    Emit($"    Change: {c.Description} | current={c.Current ?? "<unknown>"} -> target={c.Target} | state={c.State} | {c.Note}");
            }

            var normalGate = ExecutionGate.Evaluate(entry, env.FeatureVersion, env.Profile.Edition, explicitOptIn: true);
            Emit($"  Normal Gate Check:  MayLeaveDryRun={normalGate.MayLeaveDryRun} ({normalGate.Reason}) [preserved]");
            if (originalBefore.SameState(OperationInfo.TargetSnapshot(applyOp)))
            {
                Emit($"  WARNING:            Original value is already {originalBefore.Value}. Running the real test now will FAIL because apply must produce an actual change.");
                Emit("                      (To test a real toggle in Sandbox, turn Transparency effects ON in Windows Settings -> Personalization -> Colors first.)");
            }
            Emit();

            SaveEvidence(evidenceDir, evidencePath, log);

            // 5. One explicit interactive step to start the real Sandbox-only validation test.
            if (Console.IsInputRedirected)
            {
                Emit("Standard input is redirected; refusing non-interactive real test (T18). Exiting in dry-run mode.");
                Emit("To run interactively inside Windows Sandbox, open Command Prompt or PowerShell (Win+R -> cmd) and run:");
                Emit(@"  C:\RevifoxSandboxTest\Revifox.SandboxTest.exe");
                SaveEvidence(evidenceDir, evidencePath, log);
                return 0;
            }

            Console.WriteLine("----------------------------------------------------------------------");
            Console.WriteLine("ONE EXPLICIT STEP TO START THE SANDBOX-ONLY REAL VALIDATION TEST:");
            Console.WriteLine($"  Entry: {SandboxSingleEntryValidation.AllowedEntryId} (visual-effects.transparency)");
            Console.WriteLine($"  Type {ConfirmPhrase} and press Enter to apply, verify, undo, and verify restoration.");
            Console.WriteLine("  Press Enter (blank) to exit now without leaving dry-run.");
            Console.Write("> ");
            var response = Console.ReadLine()?.Trim();
            if (!string.Equals(response, ConfirmPhrase, StringComparison.Ordinal))
            {
                Emit("4. REAL TEST NOT STARTED (user stayed in dry-run mode).");
                SaveEvidence(evidenceDir, evidencePath, log);
                return 0;
            }

            // Re-verify Windows Sandbox boundary immediately before any mutation.
            var recheckBoundary = SandboxBoundaryGuard.Evaluate();
            if (!recheckBoundary.IsInsideWindowsSandbox)
            {
                Emit("4. REFUSED: Sandbox boundary check failed immediately before real run.");
                SaveEvidence(evidenceDir, evidencePath, log);
                WaitBeforeExit();
                return 4;
            }

            Emit("4. SANDBOX-ONLY REAL VALIDATION RUN (APPLY -> VERIFY -> UNDO -> VERIFY)");
            var outcome = SandboxSingleEntryValidation.Run(
                batchId: "m6-sandbox-val",
                rawEntry: entry,
                featureVersion: env.FeatureVersion,
                pc: env.Profile,
                approvedEntryIds: approved,
                explicitOptIn: true,
                journal: journal,
                adapter: adapter,
                targets: adapter,
                preflight: preflight);

            Emit($"  ChangeId:           {outcome.ChangeId ?? "<none>"}");
            Emit($"  Original Before:    {outcome.OriginalBefore?.Serialize() ?? "<none>"}");
            Emit($"  After Apply:        {outcome.AfterApply?.Serialize() ?? "<none>"}");
            Emit($"  Adapter Verify:     {(outcome.VerifyResult is { } v ? $"{v.Outcome} {v.Reason}".TrimEnd() : "<not run>")}");
            Emit($"  Undo Outcome:       {(outcome.UndoResult is { } u ? $"{u.Verdict} (WorldChanged={u.WorldChanged}, State={u.State}) — {u.Explanation}" : "<not run>")}");
            Emit($"  After Undo:         {outcome.AfterUndo?.Serialize() ?? "<none>"}");
            Emit($"  Exact Restore:      {(outcome.OriginalBefore is not null && outcome.AfterUndo is not null && outcome.AfterUndo.SameState(outcome.OriginalBefore))}");
            Emit($"  Journal Integrity:  {outcome.JournalIntegrityOk}");
            Emit();
            Emit(outcome.Passed
                ? "RESULT: PASS — original recorded, real change applied and verified, undo restored exact original state."
                : "RESULT: FAIL — " + outcome.FailureReason);

            journal.Dispose();
            SaveEvidence(evidenceDir, evidencePath, log);
            CopyJournalCopy(dataDir.GetFilePath(ChangeJournal.FileName), Path.Combine(evidenceDir, "journal-copy.db"));
            PrintSaveInstructions(evidencePath);
            WaitBeforeExit();
            return outcome.Passed ? 0 : 1;
        }
        catch (Exception ex)
        {
            Emit($"UNHANDLED ERROR: {ex.GetType().Name}: {ex.Message}");
            SaveEvidence(evidenceDir, evidencePath, log);
            PrintSaveInstructions(evidencePath);
            WaitBeforeExit();
            return 1;
        }
    }

    private static void SaveEvidence(string evidenceDir, string evidencePath, StringBuilder log)
    {
        try
        {
            Directory.CreateDirectory(evidenceDir);
            File.WriteAllText(evidencePath, log.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Warning: could not save evidence file: " + ex.Message);
        }
    }

    private static void CopyJournalCopy(string sourceJournal, string destination)
    {
        try
        {
            if (File.Exists(sourceJournal))
                File.Copy(sourceJournal, destination, overwrite: true);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Warning: could not copy journal file: " + ex.Message);
        }
    }

    private static void PrintSaveInstructions(string evidencePath)
    {
        Console.WriteLine();
        Console.WriteLine("======================================================================");
        Console.WriteLine("SAVE EVIDENCE BEFORE CLOSING WINDOWS SANDBOX");
        Console.WriteLine("The shared build folder is READ-ONLY, so Sandbox discards local files on close.");
        Console.WriteLine($"Evidence file saved inside Sandbox at: {PathPrivacy.Sanitize(evidencePath)}");
        Console.WriteLine("To save it to the host PC BEFORE closing Sandbox:");
        Console.WriteLine("  Option A: Open Desktop\\Revifox-M6-Evidence, select m6-first-test-evidence.txt (and journal-copy.db), press Ctrl+C, then Ctrl+V into docs\\gate-test\\raw\\ on the host PC.");
        Console.WriteLine("  Option B: In Sandbox PowerShell run:");
        Console.WriteLine("            Get-Content \"$env:USERPROFILE\\Desktop\\Revifox-M6-Evidence\\m6-first-test-evidence.txt\" | Set-Clipboard");
        Console.WriteLine("            and paste into docs\\gate-test\\raw\\m6-first-sandbox-test.txt on the host PC.");
        Console.WriteLine("======================================================================");
    }

    private static void WaitBeforeExit()
    {
        if (!Console.IsInputRedirected)
        {
            Console.Write("Press Enter to close...");
            Console.ReadLine();
        }
    }
}
