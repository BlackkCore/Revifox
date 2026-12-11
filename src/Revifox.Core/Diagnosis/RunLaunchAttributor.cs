namespace Revifox.Core;

/// <summary>Provenance of how a process's Run-registration launch origin was established.</summary>
public enum StartupLaunchOriginSource
{
    /// <summary>No launch-origin provenance available.</summary>
    None = 0,

    /// <summary>Only parent ancestry + command-line correlation observed; insufficient to prove Run-key launch over a manual Explorer launch with identical arguments.</summary>
    CorrelationOnlyUnverified = 1,

    /// <summary>Verified directly from a Windows Run-loader ETW / kernel launch provenance source.</summary>
    WindowsEtwRunLoaderVerified = 2,

    /// <summary>Verified by an authorized isolated lab fixture proving Run-registration launch origin.</summary>
    IsolatedLabFixtureVerified = 3,
}

/// <summary>
/// Read-only observed Windows process ancestry, token identity, hashed command-line fingerprint, and launch-origin
/// provenance used for Run-launch attribution. Raw paths, command lines, and SIDs are never persisted.
/// </summary>
public sealed record ObservedProcessAncestry(
    int ProcessId,
    DateTimeOffset ProcessCreationTimeUtc,
    string ExecutableFileName,
    string? ImagePathFingerprint,
    int ParentProcessId,
    DateTimeOffset? ParentCreationTimeUtc,
    string? ParentExecutableFileName,
    string OwnerPseudoKey,
    string? LogonSessionId,
    string? CommandLineFingerprint = null,
    StartupLaunchOriginSource OriginSource = StartupLaunchOriginSource.None,
    string? VerifiedRunTargetRef = null);

/// <summary>
/// Deterministic Run-launch attribution engine.
/// Populates <see cref="ProcessCounterSample.Launch"/> ONLY when ALL of the following hold simultaneously:
/// 1. Exact owner SID and exact logon session LUID match.
/// 2. Trusted logon shell parent (<c>explorer.exe</c> or <c>userinit.exe</c>) created during initial logon
/// (at or before child, at or after boot, within logon shell init window) with no PID reuse.
/// 3. Process created within the bounded post-logon startup window (rejects delayed/manual launches).
/// 4. Exact command-line fingerprint matches the exact Run registration command (parent ancestry + exe path
/// alone NEVER establish Run-entry attribution; manual launches from <c>explorer.exe</c>, different arguments,
/// or missing command-line evidence fail closed).
/// 5. Exact image-path fingerprint matches when supplied, and 1:1 unambiguous mapping across all Run targets
/// (rejects multiple registrations sharing an executable or command line).
/// 6. The directly observed launch source identifies the exact Run registration independently of ancestry and arguments.
/// </summary>
public static class RunLaunchAttributor
{
    private static readonly HashSet<string> TrustedLogonShellParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe",
        "userinit.exe",
    };

    /// <summary>Canonical privacy-safe fingerprint for comparing a Run registration command against a live process command line.</summary>
    public static string? ComputeCommandLineFingerprint(string? rawCommandLine)
    {
        if (string.IsNullOrWhiteSpace(rawCommandLine)) return null;
        var normalized = NormalizeCommandLine(rawCommandLine);
        return normalized.Length == 0 ? null : EvidenceRecord.PrivacySafeFingerprint("proc-cmdline", normalized);
    }

    public static ReaderResult<IReadOnlyList<ProcessCounterSample>> Attribute(
        StartupDiscoverySnapshot discovery,
        ReaderResult<IReadOnlyList<ProcessCounterSample>> processSamples,
        IReadOnlyList<ObservedProcessAncestry> ancestry,
        long postLogonWindowMs = 60_000,
        IReadOnlyDictionary<string, string>? targetImagePathFingerprints = null,
        IReadOnlyDictionary<string, string>? targetCommandLineFingerprints = null)
    {
        ArgumentNullException.ThrowIfNull(discovery);
        ArgumentNullException.ThrowIfNull(processSamples);
        ArgumentNullException.ThrowIfNull(ancestry);

        if (processSamples.Status != SourceStatus.Ok || processSamples.Data.Count == 0 || ancestry.Count == 0)
            return processSamples;

        // Parent ancestry alone MUST NOT establish Run-entry attribution: require command-line origin map.
        if (targetCommandLineFingerprints is null || targetCommandLineFingerprints.Count == 0)
            return processSamples;

        var ctx = discovery.Context;
        if (!ctx.HasTrustworthyBootAndLogon
            || string.IsNullOrWhiteSpace(ctx.BootId)
            || string.IsNullOrWhiteSpace(ctx.LogonSessionId)
            || ctx.LogonTimeUtc is not { } logonTimeUtc)
            return processSamples;

        var windowEnd = logonTimeUtc.AddMilliseconds(Math.Max(1_000, postLogonWindowMs));
        var shellInitDeadline = logonTimeUtc.AddSeconds(30);

        // Detect PID reuse across observed ancestry or counter samples.
        var reusedPids = new HashSet<int>();
        var pidCreatedMap = new Dictionary<int, DateTimeOffset>();
        void TrackPid(int pid, DateTimeOffset created)
        {
            if (pid <= 4 || created <= DateTimeOffset.MinValue) return;
            if (pidCreatedMap.TryGetValue(pid, out var existing) && existing != created)
                reusedPids.Add(pid);
            else
                pidCreatedMap[pid] = created;
        }
        foreach (var a in ancestry) TrackPid(a.ProcessId, a.ProcessCreationTimeUtc);
        foreach (var s in processSamples.Data) TrackPid(s.ProcessId, s.ProcessCreationTimeUtc);

        var runTargets = discovery.Targets
            .Where(t => t.Source is StartupSource.RunKeyUser or StartupSource.RunKeyMachine or StartupSource.RunKey32
                        && t.ApprovalEnabled != false
                        && !string.IsNullOrWhiteSpace(t.ExecutableFileName)
                        && !string.IsNullOrWhiteSpace(t.CommandFingerprint))
            .ToList();
        if (runTargets.Count == 0) return processSamples;

        // Reject multiple registrations sharing the same (OwnerPseudoKey, ExecutableFileName) OR same command-line fingerprint.
        var targetExeCounts = runTargets
            .GroupBy(t => (t.OwnerPseudoKey, Exe: t.ExecutableFileName!.ToLowerInvariant()))
            .ToDictionary(g => g.Key, g => g.Count());
        var targetCmdLineCounts = runTargets
            .Where(t => targetCommandLineFingerprints.TryGetValue(t.TargetRef, out var fp) && !string.IsNullOrWhiteSpace(fp))
            .GroupBy(t => (t.OwnerPseudoKey, CmdFp: targetCommandLineFingerprints[t.TargetRef]))
            .ToDictionary(g => g.Key, g => g.Count());

        var attributionByPidCreated = new Dictionary<(int Pid, DateTimeOffset Created), StartupLaunchIdentity>();
        foreach (var target in runTargets)
        {
            var exeKey = target.ExecutableFileName!.ToLowerInvariant();
            if (targetExeCounts.GetValueOrDefault((target.OwnerPseudoKey, exeKey)) != 1)
                continue;

            if (!targetCommandLineFingerprints.TryGetValue(target.TargetRef, out var expectedCmdLineFp)
                || string.IsNullOrWhiteSpace(expectedCmdLineFp))
                continue;

            if (targetCmdLineCounts.GetValueOrDefault((target.OwnerPseudoKey, expectedCmdLineFp)) != 1)
                continue;

            var windowStart = target.IsMachineWide ? (ctx.BootTimeUtc ?? logonTimeUtc) : logonTimeUtc;
            string? expectedPathFp = null;
            targetImagePathFingerprints?.TryGetValue(target.TargetRef, out expectedPathFp);

            var candidates = new List<(ObservedProcessAncestry Anc, string ParentExe)>();
            foreach (var anc in ancestry)
            {
                if (anc.ProcessId <= 4 || anc.ProcessCreationTimeUtc <= DateTimeOffset.MinValue) continue;
                if (reusedPids.Contains(anc.ProcessId) || reusedPids.Contains(anc.ParentProcessId)) continue;
                if (!string.Equals(anc.ExecutableFileName, target.ExecutableFileName, StringComparison.OrdinalIgnoreCase)) continue;
                if (!string.Equals(anc.OwnerPseudoKey, target.OwnerPseudoKey, StringComparison.Ordinal)) continue;
                if (!string.Equals(anc.LogonSessionId, ctx.LogonSessionId, StringComparison.OrdinalIgnoreCase)) continue;
                if (anc.ProcessCreationTimeUtc < windowStart || anc.ProcessCreationTimeUtc > windowEnd) continue;

                // Mandatory verified launch-origin provenance: correlation alone (even identical path + identical args
                // from explorer.exe inside the logon window) NEVER proves Run-key launch over a manual user launch.
                if (anc.OriginSource is not (StartupLaunchOriginSource.WindowsEtwRunLoaderVerified or StartupLaunchOriginSource.IsolatedLabFixtureVerified)
                    || !string.Equals(anc.VerifiedRunTargetRef, target.TargetRef, StringComparison.Ordinal))
                    continue;

                // Mandatory command-line origin proof: parent ancestry alone is NEVER sufficient!
                if (string.IsNullOrWhiteSpace(anc.CommandLineFingerprint)
                    || !string.Equals(anc.CommandLineFingerprint, expectedCmdLineFp, StringComparison.Ordinal))
                    continue;

                // Parent MUST be the initial logon shell (explorer.exe / userinit.exe) created at or before child and within shell init window.
                if (string.IsNullOrWhiteSpace(anc.ParentExecutableFileName)
                    || !TrustedLogonShellParents.Contains(anc.ParentExecutableFileName))
                    continue;
                if (anc.ParentCreationTimeUtc is not { } parentCreated
                    || parentCreated > anc.ProcessCreationTimeUtc
                    || parentCreated > shellInitDeadline
                    || (ctx.BootTimeUtc is { } boot && parentCreated < boot))
                    continue;

                // When an image-path fingerprint is supplied, require exact match (blocks spoofed same-name exe).
                if (!string.IsNullOrWhiteSpace(expectedPathFp)
                    && (string.IsNullOrWhiteSpace(anc.ImagePathFingerprint)
                        || !string.Equals(expectedPathFp, anc.ImagePathFingerprint, StringComparison.Ordinal)))
                    continue;

                candidates.Add((anc, anc.ParentExecutableFileName.ToLowerInvariant()));
            }

            if (candidates.Count != 1) continue;

            var (matched, parentExe) = candidates[0];
            var workloadFp = EvidenceRecord.PrivacySafeFingerprint(
                "run-launch-v1",
                $"{ctx.BootId}|{ctx.LogonSessionId}|{parentExe}|{target.CommandFingerprint}|{expectedCmdLineFp}");

            attributionByPidCreated[(matched.ProcessId, matched.ProcessCreationTimeUtc)] = new StartupLaunchIdentity(
                TargetRef: target.TargetRef,
                OwnerPseudoKey: target.OwnerPseudoKey,
                CommandFingerprint: target.CommandFingerprint!,
                BootId: ctx.BootId,
                LogonSessionId: ctx.LogonSessionId,
                WorkloadFingerprint: workloadFp);
        }

        if (attributionByPidCreated.Count == 0)
            return processSamples;

        var enriched = new List<ProcessCounterSample>(processSamples.Data.Count);
        foreach (var sample in processSamples.Data)
        {
            if (sample.Launch is null
                && !reusedPids.Contains(sample.ProcessId)
                && attributionByPidCreated.TryGetValue((sample.ProcessId, sample.ProcessCreationTimeUtc), out var id))
            {
                enriched.Add(sample with { Launch = id });
            }
            else
            {
                enriched.Add(sample);
            }
        }

        return ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok(enriched);
    }

    private static string NormalizeCommandLine(string raw)
    {
        // Collapse repeated whitespace and trim quotes around normalized lowercase command for deterministic comparison.
        var trimmed = raw.Trim();
        if (trimmed.Length == 0) return "";
        var sb = new System.Text.StringBuilder(trimmed.Length);
        var prevSpace = false;
        foreach (var ch in trimmed)
        {
            if (char.IsWhiteSpace(ch))
            {
                if (!prevSpace) { sb.Append(' '); prevSpace = true; }
            }
            else
            {
                sb.Append(char.ToLowerInvariant(ch));
                prevSpace = false;
            }
        }
        return sb.ToString();
    }
}
