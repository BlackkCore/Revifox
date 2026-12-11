using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Revifox.Core;
using Revifox.Ipc.Server;
using Revifox.Windows.Security;

namespace Revifox.Updater;

/// <summary>
/// Signed, monotonic, version-bound, interruption-recoverable app updater.
/// <para>
/// Security invariants:
/// <list type="bullet">
/// <item>Release metadata is cryptographically authenticated via ECDSA P-256 (pinned root -> KeyList -> SignedAppUpdateManifest).</item>
/// <item>HTTPS-only download URLs (never HTTP, file, or UNC).</item>
/// <item>Monotonic version floor (both monotonic integer AND semantic MSI ProductVersion) persisted in the admin-only updates directory.</item>
/// <item>Staged strictly inside the admin-only updates directory (no reparse points, plain <c>.msi</c> filename).</item>
/// <item>SHA-256 hash, Authenticode + pinned publisher (<see cref="ISignatureVerifier"/>), AND MSI <c>ProductVersion</c>/<c>UpgradeCode</c>
/// binding (<see cref="IMsiPackageInspector"/>) verified BEFORE promotion and AGAIN immediately before launch.</item>
/// <item>Dry-run default; live execution requires <c>dryRun: false</c> AND <c>explicitOptIn: true</c>.</item>
/// <item>Interrupted download, staging, or install leaves the previously installed version working and cleans partial staging files.</item>
/// </list>
/// </para>
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AppUpdateManager
{
    public const string DefaultUpgradeCode = Revifox.Catalog.OuterReleaseRecordV1.ExpectedUpgradeCode;
    public const string StateFileName = "update-state.json";
    public const string StagingSubfolder = "staging";
    public const string ReadySubfolder = "ready";

    private readonly string _updatesRoot;
    private readonly string _stagingDir;
    private readonly string _readyDir;
    private readonly string _statePath;
    private readonly ISignatureVerifier _signatureVerifier;
    private readonly byte[] _pinnedRootPublicKey;
    private readonly IMsiPackageInspector _msiInspector;
    private readonly string _expectedUpgradeCode;
    private readonly bool _enforceAdminAcl;

    /// <summary>Test hook called at named interruption boundaries during download/stage/apply.</summary>
    internal Action<string>? KillPoint { get; set; }

    public AppUpdateManager(
        string updatesRootDirectory,
        ISignatureVerifier signatureVerifier,
        byte[]? pinnedRootPublicKey = null,
        IMsiPackageInspector? msiInspector = null,
        string? expectedUpgradeCode = null,
        bool enforceAdminAcl = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(updatesRootDirectory);
        _signatureVerifier = signatureVerifier ?? throw new ArgumentNullException(nameof(signatureVerifier));
        _updatesRoot = Path.GetFullPath(updatesRootDirectory);
        _stagingDir = Path.Combine(_updatesRoot, StagingSubfolder);
        _readyDir = Path.Combine(_updatesRoot, ReadySubfolder);
        _statePath = Path.Combine(_updatesRoot, StateFileName);
        _pinnedRootPublicKey = pinnedRootPublicKey is { Length: > 0 } ? (byte[])pinnedRootPublicKey.Clone() : [];
        _msiInspector = msiInspector ?? new WindowsMsiPackageInspector();
        _expectedUpgradeCode = WindowsMsiPackageInspector.NormalizeGuid(expectedUpgradeCode ?? DefaultUpgradeCode);
        _enforceAdminAcl = enforceAdminAcl;
    }

    public AppUpdateState LoadState(string currentInstalledVersion = "1.0.0", long currentMonotonicVersion = 1)
    {
        EnsureRootSafe();
        if (!File.Exists(_statePath))
        {
            return new AppUpdateState
            {
                InstalledVersion = currentInstalledVersion,
                InstalledMonotonicVersion = currentMonotonicVersion,
                HighestAcceptedVersion = currentMonotonicVersion,
                HighestAcceptedSemVer = currentInstalledVersion,
                Stage = UpdateStage.Idle,
            };
        }

        try
        {
            var bytes = File.ReadAllBytes(_statePath);
            var loaded = JsonSerializer.Deserialize(bytes, UpdaterJsonContext.Default.AppUpdateState);
            return loaded ?? throw new InvalidOperationException("Corrupt update state.");
        }
        catch (Exception ex) when (ex is JsonException or IOException or InvalidOperationException)
        {
            // Fail closed. Falling back to the installed version would discard a newer accepted release (the floor) and let an older signed release back in.
            throw new UpdateStateUnreadableException("The update state is unreadable; updates stay refused until a verified setup repairs it.", ex);
        }
    }

    /// <summary>
    /// Recovers from an interrupted download, staging, or install attempt so the existing installation keeps working.
    /// Never lowers <see cref="AppUpdateState.HighestAcceptedVersion"/> or <see cref="AppUpdateState.HighestAcceptedSemVer"/>.
    /// </summary>
    public UpdateRecoveryReport RecoverFromInterruption(string currentInstalledVersion, long currentMonotonicVersion)
    {
        EnsureRootSafe();
        var state = LoadState(currentInstalledVersion, currentMonotonicVersion);
        CleanDirectory(_stagingDir);

        switch (state.Stage)
        {
            case UpdateStage.Downloading:
                var afterDownload = state with
                {
                    Stage = UpdateStage.Idle,
                    PendingMonotonicVersion = null,
                    PendingVersion = null,
                    PendingInstallerFileName = null,
                    PendingSha256 = null,
                    LastNote = "Cleaned up interrupted download; existing version remains active.",
                };
                SaveStateAtomic(afterDownload);
                return new UpdateRecoveryReport(true, true, UpdateStage.Idle, afterDownload.LastNote!);

            case UpdateStage.Applying:
                if (state.PendingMonotonicVersion is { } pending && currentMonotonicVersion >= pending)
                {
                    CleanDirectory(_readyDir);
                    var completed = state with
                    {
                        InstalledVersion = currentInstalledVersion,
                        InstalledMonotonicVersion = currentMonotonicVersion,
                        HighestAcceptedVersion = Math.Max(state.HighestAcceptedVersion, currentMonotonicVersion),
                        HighestAcceptedSemVer = MaxVersionText(state.HighestAcceptedSemVer, currentInstalledVersion),
                        Stage = UpdateStage.Completed,
                        PendingMonotonicVersion = null,
                        PendingVersion = null,
                        PendingInstallerFileName = null,
                        PendingSha256 = null,
                        LastNote = $"Confirmed upgrade to {currentInstalledVersion}.",
                    };
                    SaveStateAtomic(completed);
                    return new UpdateRecoveryReport(true, true, UpdateStage.Completed, completed.LastNote!);
                }

                // Upgrade was interrupted before completing: old version is still installed and working.
                CleanDirectory(_readyDir);
                var rolledBack = state with
                {
                    InstalledVersion = currentInstalledVersion,
                    InstalledMonotonicVersion = currentMonotonicVersion,
                    HighestAcceptedVersion = Math.Max(state.HighestAcceptedVersion, currentMonotonicVersion),
                    HighestAcceptedSemVer = MaxVersionText(state.HighestAcceptedSemVer, currentInstalledVersion),
                    Stage = UpdateStage.RolledBack,
                    PendingMonotonicVersion = null,
                    PendingVersion = null,
                    PendingInstallerFileName = null,
                    PendingSha256 = null,
                    LastNote = $"Interrupted update did not complete; existing version {currentInstalledVersion} remains intact.",
                };
                SaveStateAtomic(rolledBack);
                return new UpdateRecoveryReport(true, true, UpdateStage.RolledBack, rolledBack.LastNote!);

            case UpdateStage.VerifiedStaged:
                if (state.PendingInstallerFileName is null || state.PendingSha256 is null || state.PendingVersion is null)
                {
                    CleanDirectory(_readyDir);
                    var reset = state with { Stage = UpdateStage.Idle, LastNote = "Cleared incomplete staged metadata." };
                    SaveStateAtomic(reset);
                    return new UpdateRecoveryReport(true, true, UpdateStage.Idle, reset.LastNote!);
                }

                var readyPath = Path.Combine(_readyDir, state.PendingInstallerFileName);
                if (!File.Exists(readyPath) || !VerifyStagedFileIntegrity(readyPath, state.PendingSha256, state.PendingVersion, out _))
                {
                    CleanDirectory(_readyDir);
                    var invalidated = state with
                    {
                        Stage = UpdateStage.RolledBack,
                        PendingMonotonicVersion = null,
                        PendingVersion = null,
                        PendingInstallerFileName = null,
                        PendingSha256 = null,
                        LastNote = "Staged update failed re-verification after restart and was discarded; existing version remains active.",
                    };
                    SaveStateAtomic(invalidated);
                    return new UpdateRecoveryReport(true, true, UpdateStage.RolledBack, invalidated.LastNote!);
                }

                return new UpdateRecoveryReport(false, true, UpdateStage.VerifiedStaged, "Verified staged update is intact and ready.");

            default:
                return new UpdateRecoveryReport(false, true, state.Stage, "No interrupted update detected.");
        }
    }

    /// <summary>
    /// Verifies cryptographically signed release metadata (<see cref="AppUpdateManifestBundle"/> against the pinned root key),
    /// downloads over HTTPS only, checks SHA-256 + Authenticode + pinned publisher, binds the signed MSI's own
    /// <c>ProductVersion</c> and <c>UpgradeCode</c> to the authenticated manifest, enforces monotonic version rules,
    /// and promotes the verified installer into the admin-only <c>ready</c> slot.
    /// </summary>
    public async Task<AppUpdateResult> StageVerifiedUpdateAsync(
        AppUpdateManifestBundle signedBundle,
        IAppUpdateTransport transport,
        string currentInstalledVersion,
        long currentMonotonicVersion,
        DateTimeOffset? nowUtc = null,
        bool onlineUpdatesEnabled = true,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(signedBundle);
        ArgumentNullException.ThrowIfNull(transport);

        if (!onlineUpdatesEnabled)
            return new AppUpdateResult(UpdateOutcome.RejectedDisabled, "Online update checks are disabled.");

        if (!TryEnsureRootSafe(out var rootReason))
            return new AppUpdateResult(UpdateOutcome.RejectedUntrustedLocation, rootReason);

        // Recover any leftover state before checking keylist/version floors.
        AppUpdateState state;
        try
        {
            _ = RecoverFromInterruption(currentInstalledVersion, currentMonotonicVersion);
            state = LoadState(currentInstalledVersion, currentMonotonicVersion);
        }
        catch (UpdateStateUnreadableException ex)
        {
            return new AppUpdateResult(UpdateOutcome.RejectedUnreadableState, ex.Message);
        }

        // 1. Authenticate release metadata cryptographically against pinned root -> root-signed KeyList.
        if (!AppManifestCodec.TryVerifyBundle(
            signedBundle,
            _pinnedRootPublicKey,
            nowUtc ?? DateTimeOffset.UtcNow,
            state.HighestKeyListVersion,
            out var manifest,
            out var keyListVersion,
            out var authError) || manifest is null)
        {
            return new AppUpdateResult(
                UpdateOutcome.RejectedUntrustedMetadata,
                "Release metadata failed cryptographic authentication: " + authError,
                State: state);
        }

        // 2. Validate manifest fields & HTTPS transport.
        if (!UpdateValidation.TryValidateHttpsUri(manifest.DownloadUrl, out var httpsUri) || httpsUri is null)
            return new AppUpdateResult(UpdateOutcome.RejectedInsecureUrl, "Update download URL must use HTTPS.", State: state);

        if (!UpdateValidation.IsSafeMsiFileName(manifest.InstallerFileName)
            || !UpdateValidation.IsValidSha256Hex(manifest.InstallerSha256)
            || manifest.InstallerSizeBytes <= 0
            || manifest.InstallerSizeBytes > UpdateValidation.MaxInstallerBytes
            || manifest.MonotonicVersion <= 0
            || !SemanticVersion.TryParse(manifest.Version, out var candidateSemVer)
            || !SemanticVersion.TryParse(currentInstalledVersion, out var installedSemVer))
        {
            return new AppUpdateResult(UpdateOutcome.RejectedInvalidManifest, "Update manifest failed strict field validation.", State: state);
        }

        if (!string.Equals(WindowsMsiPackageInspector.NormalizeGuid(manifest.UpgradeCode), _expectedUpgradeCode, StringComparison.OrdinalIgnoreCase))
            return new AppUpdateResult(UpdateOutcome.RejectedVersionBindingMismatch, "Manifest UpgradeCode does not match this product.", State: state);

        // 3. Enforce monotonic version floor (BOTH monotonic counter AND semantic version).
        var effectiveFloor = Math.Max(state.HighestAcceptedVersion, currentMonotonicVersion);
        var effectiveSemVerFloor = SemanticVersion.TryParse(state.HighestAcceptedSemVer, out var storedSemVer) && storedSemVer!.CompareTo(installedSemVer) > 0
            ? storedSemVer
            : installedSemVer!;

        if (manifest.MonotonicVersion < effectiveFloor || candidateSemVer!.CompareTo(effectiveSemVerFloor) < 0)
        {
            return new AppUpdateResult(
                UpdateOutcome.RejectedDowngrade,
                $"Refused downgrade: candidate {manifest.Version} (#{manifest.MonotonicVersion}) is below floor {effectiveSemVerFloor} (#{effectiveFloor}).",
                State: state);
        }

        if (manifest.MonotonicVersion == effectiveFloor || candidateSemVer.CompareTo(effectiveSemVerFloor) == 0)
        {
            if (state.HighestAcceptedSha256 is not null
                && !ConstantTimeHexEquals(state.HighestAcceptedSha256, manifest.InstallerSha256))
            {
                return new AppUpdateResult(
                    UpdateOutcome.RejectedReplayMismatch,
                    "Refused replay: candidate has the same version as previously accepted but a different SHA-256.",
                    State: state);
            }

            if (manifest.MonotonicVersion <= currentMonotonicVersion || candidateSemVer.CompareTo(installedSemVer) <= 0)
                return new AppUpdateResult(UpdateOutcome.UpToDate, "Already running this version.", State: state);
        }

        // 4. Mark Downloading durably before touching staging.
        var downloadingState = state with
        {
            InstalledVersion = currentInstalledVersion,
            InstalledMonotonicVersion = currentMonotonicVersion,
            HighestAcceptedVersion = effectiveFloor,
            HighestAcceptedSemVer = effectiveSemVerFloor.ToString(),
            HighestKeyListVersion = Math.Max(state.HighestKeyListVersion, keyListVersion),
            Stage = UpdateStage.Downloading,
            PendingMonotonicVersion = manifest.MonotonicVersion,
            PendingVersion = manifest.Version,
            PendingInstallerFileName = manifest.InstallerFileName,
            PendingSha256 = manifest.InstallerSha256.ToUpperInvariant(),
        };
        SaveStateAtomic(downloadingState);
        KillPoint?.Invoke("AfterMarkDownloading");

        byte[] payload;
        try
        {
            payload = await transport.DownloadAsync(httpsUri, manifest.InstallerSizeBytes, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            SaveStateAtomic(state with { Stage = UpdateStage.Idle, LastNote = "Download failed: " + ex.GetType().Name });
            return new AppUpdateResult(UpdateOutcome.DownloadFailed, "Download failed; existing version unchanged.");
        }

        if (payload.Length != manifest.InstallerSizeBytes)
        {
            SaveStateAtomic(state with { Stage = UpdateStage.Idle, LastNote = "Downloaded size mismatch." });
            return new AppUpdateResult(UpdateOutcome.RejectedHashMismatch, "Downloaded installer size does not match manifest.");
        }

        // 5. Verify SHA-256 before writing to ready slot.
        var actualHash = Convert.ToHexString(SHA256.HashData(payload));
        if (!ConstantTimeHexEquals(actualHash, manifest.InstallerSha256))
        {
            SaveStateAtomic(state with { Stage = UpdateStage.Idle, LastNote = "Downloaded SHA-256 mismatch." });
            return new AppUpdateResult(UpdateOutcome.RejectedHashMismatch, "Downloaded installer SHA-256 does not match manifest.");
        }

        // 6. Write to admin-only staging directory and flush to disk.
        CleanDirectory(_stagingDir);
        Directory.CreateDirectory(_stagingDir);
        var stagedPath = Path.Combine(_stagingDir, manifest.InstallerFileName);
        if (!AppPaths.IsPathUnderRoot(stagedPath, _stagingDir) || !DirectoryAclGuard.VerifyNoReparsePointsInPath(stagedPath).IsCompliant)
            return new AppUpdateResult(UpdateOutcome.RejectedUntrustedLocation, "Staging path failed boundary/reparse check.");

        using (var fs = new FileStream(stagedPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            fs.Write(payload);
            fs.Flush(flushToDisk: true);
        }
        KillPoint?.Invoke("AfterStageWrite");

        // 7. Verify Authenticode signature + pinned publisher BEFORE inspecting/promoting.
        if (!_signatureVerifier.IsSignedByUs(stagedPath))
        {
            CleanDirectory(_stagingDir);
            SaveStateAtomic(state with { Stage = UpdateStage.Idle, LastNote = "Staged installer failed Authenticode/publisher verification." });
            return new AppUpdateResult(UpdateOutcome.RejectedBadSignature, "Installer signature or pinned publisher verification failed.");
        }
        KillPoint?.Invoke("AfterSignatureVerified");

        // 8. Bind authenticated manifest version & product identity to the signed MSI binary itself.
        if (!VerifyMsiBinding(stagedPath, manifest.Version, out var bindingError))
        {
            CleanDirectory(_stagingDir);
            SaveStateAtomic(state with { Stage = UpdateStage.Idle, LastNote = "Signed MSI version/UpgradeCode binding failed: " + bindingError });
            return new AppUpdateResult(UpdateOutcome.RejectedVersionBindingMismatch, bindingError);
        }
        KillPoint?.Invoke("AfterMsiBindingVerified");

        // 9. Promote atomically into ready slot.
        CleanDirectory(_readyDir);
        Directory.CreateDirectory(_readyDir);
        var readyPath = Path.Combine(_readyDir, manifest.InstallerFileName);
        File.Move(stagedPath, readyPath, overwrite: true);
        KillPoint?.Invoke("AfterPromoteReady");

        var verifiedState = state with
        {
            InstalledVersion = currentInstalledVersion,
            InstalledMonotonicVersion = currentMonotonicVersion,
            HighestAcceptedVersion = manifest.MonotonicVersion,
            HighestAcceptedSemVer = candidateSemVer.ToString(),
            HighestKeyListVersion = Math.Max(state.HighestKeyListVersion, keyListVersion),
            HighestAcceptedSha256 = actualHash,
            Stage = UpdateStage.VerifiedStaged,
            PendingMonotonicVersion = manifest.MonotonicVersion,
            PendingVersion = manifest.Version,
            PendingInstallerFileName = manifest.InstallerFileName,
            PendingSha256 = actualHash,
            LastNote = $"Verified and staged {manifest.Version}.",
        };
        SaveStateAtomic(verifiedState);

        return new AppUpdateResult(UpdateOutcome.StagedAndVerified, verifiedState.LastNote!, readyPath, verifiedState);
    }

    /// <summary>
    /// Executes the verified staged installer from the admin-only <c>ready</c> location.
    /// Defaults strictly to dry-run (<paramref name="dryRun"/> = true); re-verifies location, reparse safety,
    /// SHA-256, Authenticode signature, AND signed MSI ProductVersion/UpgradeCode immediately before launching.
    /// </summary>
    public AppUpdateResult ApplyStagedUpdate(
        IInstallerRunner runner,
        bool dryRun = true,
        bool explicitOptIn = false)
    {
        ArgumentNullException.ThrowIfNull(runner);

        if (!TryEnsureRootSafe(out var rootReason))
            return new AppUpdateResult(UpdateOutcome.RejectedUntrustedLocation, rootReason);

        AppUpdateState state;
        try { state = LoadState(); }
        catch (UpdateStateUnreadableException ex) { return new AppUpdateResult(UpdateOutcome.RejectedUnreadableState, ex.Message); }
        if (state.Stage != UpdateStage.VerifiedStaged
            || state.PendingInstallerFileName is null
            || state.PendingSha256 is null
            || state.PendingVersion is null)
        {
            return new AppUpdateResult(UpdateOutcome.RejectedInvalidManifest, "No verified staged update is ready to apply.", State: state);
        }

        var readyPath = Path.Combine(_readyDir, state.PendingInstallerFileName);
        if (!AppPaths.IsPathUnderRoot(readyPath, _readyDir) || !DirectoryAclGuard.VerifyNoReparsePointsInPath(readyPath).IsCompliant)
            return new AppUpdateResult(UpdateOutcome.RejectedUntrustedLocation, "Staged installer path failed admin-location/reparse check.", State: state);

        if (!File.Exists(readyPath))
            return new AppUpdateResult(UpdateOutcome.RejectedInvalidManifest, "Staged installer file is missing.", State: state);

        // Re-verify hash, signature, AND MSI version binding immediately before execution (TOCTOU defense).
        if (!VerifyStagedFileIntegrity(readyPath, state.PendingSha256, state.PendingVersion, out var verifyOutcome))
        {
            CleanDirectory(_readyDir);
            SaveStateAtomic(state with { Stage = UpdateStage.RolledBack, LastNote = "Pre-launch re-verification failed." });
            return new AppUpdateResult(verifyOutcome, "Staged installer failed pre-launch hash, signature, or MSI version-binding verification.", State: state);
        }

        if (dryRun || !explicitOptIn)
        {
            return new AppUpdateResult(
                UpdateOutcome.DryRunVerified,
                "Dry-run: verified staged installer is ready to run from the admin-only directory (no installer executed).",
                readyPath,
                state);
        }

        var applying = state with { Stage = UpdateStage.Applying, LastNote = $"Launching verified installer for {state.PendingVersion}." };
        SaveStateAtomic(applying);
        KillPoint?.Invoke("BeforeInstallerRun");

        var exitCode = runner.RunMsi(readyPath);
        KillPoint?.Invoke("AfterInstallerRun");

        if (exitCode is 0 or 3010)
        {
            var completed = applying with
            {
                InstalledVersion = state.PendingVersion ?? state.InstalledVersion,
                InstalledMonotonicVersion = state.PendingMonotonicVersion ?? state.InstalledMonotonicVersion,
                Stage = UpdateStage.Completed,
                PendingMonotonicVersion = null,
                PendingVersion = null,
                PendingInstallerFileName = null,
                PendingSha256 = null,
                LastNote = exitCode == 3010 ? "Update applied (restart required)." : "Update applied successfully.",
            };
            CleanDirectory(_readyDir);
            SaveStateAtomic(completed);
            return new AppUpdateResult(UpdateOutcome.Applied, completed.LastNote!, null, completed);
        }

        // Installer failed / cancelled: leave existing version working and mark RolledBack.
        var failed = applying with
        {
            Stage = UpdateStage.RolledBack,
            LastNote = $"Installer exited with code {exitCode}; previous version remains active.",
        };
        SaveStateAtomic(failed);
        return new AppUpdateResult(UpdateOutcome.ApplyFailed, failed.LastNote!, readyPath, failed);
    }

    private bool VerifyStagedFileIntegrity(string filePath, string expectedSha256, string expectedVersion, out UpdateOutcome failureOutcome)
    {
        failureOutcome = UpdateOutcome.RejectedBadSignature;
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(filePath).IsCompliant)
        {
            failureOutcome = UpdateOutcome.RejectedUntrustedLocation;
            return false;
        }
        string actualHash;
        using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            actualHash = Convert.ToHexString(SHA256.HashData(fs));
        }
        if (!ConstantTimeHexEquals(actualHash, expectedSha256))
        {
            failureOutcome = UpdateOutcome.RejectedHashMismatch;
            return false;
        }
        if (!_signatureVerifier.IsSignedByUs(filePath))
        {
            failureOutcome = UpdateOutcome.RejectedBadSignature;
            return false;
        }
        if (!VerifyMsiBinding(filePath, expectedVersion, out _))
        {
            failureOutcome = UpdateOutcome.RejectedVersionBindingMismatch;
            return false;
        }
        return true;
    }

    private bool VerifyMsiBinding(string msiPath, string expectedVersion, out string error)
    {
        error = "";
        if (!_msiInspector.TryReadMetadata(msiPath, out var meta, out var readErr) || meta is null)
        {
            error = "Signed MSI metadata inspection failed: " + readErr;
            return false;
        }

        if (!string.Equals(WindowsMsiPackageInspector.NormalizeGuid(meta.UpgradeCode), _expectedUpgradeCode, StringComparison.OrdinalIgnoreCase))
        {
            error = $"Signed MSI UpgradeCode '{meta.UpgradeCode}' does not match expected '{_expectedUpgradeCode}'.";
            return false;
        }

        // ProductVersion carries only the numeric core; the full version is the installer's RevifoxSemVer (as in GitHubReleaseUpdater).
        if (!Version.TryParse(meta.ProductVersion?.Trim(), out var core)
            || !SemanticVersion.TryParse(meta.SemVer, out var actual)
            || !SemanticVersion.TryParse(expectedVersion, out var expected))
        {
            error = "Signed MSI or manifest version is missing or malformed.";
            return false;
        }

        if (core != expected!.CoreVersion || actual!.CompareTo(expected) != 0)
        {
            error = $"Signed MSI version '{meta.SemVer}' does not match authenticated manifest version '{expectedVersion}'.";
            return false;
        }

        return true;
    }

    private static string MaxVersionText(string? a, string b) =>
        SemanticVersion.TryParse(a, out var va) && SemanticVersion.TryParse(b, out var vb)
            ? (va!.CompareTo(vb) >= 0 ? va : vb!).ToString()
            : b;

    private void EnsureRootSafe()
    {
        if (!TryEnsureRootSafe(out var reason))
            throw new UnauthorizedAccessException(reason);
    }

    private bool TryEnsureRootSafe(out string reason)
    {
        reason = "";
        var reparse = DirectoryAclGuard.VerifyNoReparsePointsInPath(_updatesRoot);
        if (!reparse.IsCompliant)
        {
            reason = "Updates directory contains a reparse point: " + string.Join("; ", reparse.Violations);
            return false;
        }

        if (!Directory.Exists(_updatesRoot))
        {
            if (_enforceAdminAcl)
            {
                var info = Directory.CreateDirectory(_updatesRoot);
                info.SetAccessControl(DirectoryAclGuard.CreateDirectorySecurity(AclProfile.AdminOnlyEngine));
            }
            else
            {
                Directory.CreateDirectory(_updatesRoot);
            }
        }

        if (_enforceAdminAcl)
        {
            var audit = DirectoryAclGuard.VerifyDirectorySecurity(_updatesRoot, AclProfile.AdminOnlyEngine);
            if (!audit.IsCompliant)
            {
                reason = "Updates directory failed admin-only ACL check: " + string.Join("; ", audit.Violations);
                return false;
            }
        }

        return true;
    }

    private void SaveStateAtomic(AppUpdateState state)
    {
        Directory.CreateDirectory(_updatesRoot);
        var tmp = _statePath + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(state, UpdaterJsonContext.Default.AppUpdateState);
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(bytes);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, _statePath, overwrite: true);
    }

    private static void CleanDirectory(string dir)
    {
        if (!Directory.Exists(dir)) return;
        foreach (var file in Directory.EnumerateFiles(dir))
        {
            try { File.Delete(file); }
            catch (IOException) { }
        }
    }

    private static bool ConstantTimeHexEquals(string a, string b)
    {
        var ba = Encoding.ASCII.GetBytes(a.ToUpperInvariant());
        var bb = Encoding.ASCII.GetBytes(b.ToUpperInvariant());
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }
}
