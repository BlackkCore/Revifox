using Microsoft.Win32;
using Revifox.Core;
using Xunit;

namespace Revifox.Windows.Tests;

/// <summary>
/// OS/SKU/arch, managed PC assessment, pending reboot indicators, and security controls
/// with strict Unknown/Denied semantics (missing/denied data NEVER implies disabled).
/// </summary>
public sealed class WindowsPolicySecurityInventoryTests
{
    [Fact]
    public void Missing_or_denied_security_keys_never_infer_disabled_and_pending_reboot_changes_fingerprint()
    {
        var reg = new FakeReg();
        reg.SetString(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", "26200");
        reg.SetNumber(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR", 1234);
        reg.SetString(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion", "25H2");
        reg.SetString(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID", "Professional");

        // Security signals: UAC explicitly enabled, SecureBoot explicitly enabled, Defender Tamper denied, HVCI & RTP absent.
        reg.SetNumber(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1);
        reg.SetNumber(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled", 1);
        reg.DenyNumber(@"SOFTWARE\Microsoft\Windows Defender\Features", "TamperProtection");
        reg.SetValueNames(@"SYSTEM\CurrentControlSet\Control\Session Manager", ["BootExecute"]);
        reg.SetSubKeyNames(@"SOFTWARE\Microsoft\Enrollments", []);

        var inv1 = WindowsPolicySecurityReader.Read(
            reg,
            readManagementFacts: r => ManagedPcReader.Read(r, () => ReaderResult<bool>.Ok(false), () => ReaderResult<bool>.Ok(false)),
            uptimeSeconds: () => 500,
            scanId: "pol-1");

        Assert.Equal(ManagedPcState.Unmanaged, inv1.ManagedPc.State);
        Assert.False(inv1.PendingReboot.AnyRebootPending);
        Assert.Equal(KnownBoolState.Enabled, inv1.Security.UacEnabled);
        Assert.Equal(KnownBoolState.Enabled, inv1.Security.SecureBootEnabled);
        Assert.Equal(KnownBoolState.Denied, inv1.Security.DefenderTamperProtection);
        // Absent keys MUST stay Unknown — NEVER Disabled!
        Assert.Equal(KnownBoolState.Unknown, inv1.Security.HvciEnabled);
        Assert.Equal(KnownBoolState.Unknown, inv1.Security.DefenderRealTimeProtection);
        Assert.Equal(3, inv1.Evidence.Count);

        // Now CBS RebootPending appears -> AnyRebootPending becomes true and fingerprint invalidates!
        reg.SetValueNames(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending", []);
        var inv2 = WindowsPolicySecurityReader.Read(
            reg,
            readManagementFacts: r => ManagedPcReader.Read(r, () => ReaderResult<bool>.Ok(false), () => ReaderResult<bool>.Ok(false)),
            uptimeSeconds: () => 500,
            scanId: "pol-2");

        Assert.True(inv2.PendingReboot.AnyRebootPending);
        Assert.Equal(KnownBoolState.Enabled, inv2.PendingReboot.CbsRebootPending);
        Assert.NotEqual(inv1.PolicySecurityFingerprint, inv2.PolicySecurityFingerprint);
    }

    private sealed class FakeReg : IRegistryReader
    {
        private readonly Dictionary<(string Key, string Name), string> _strings = new();
        private readonly Dictionary<(string Key, string Name), long> _numbers = new();
        private readonly HashSet<(string Key, string Name)> _deniedNumbers = new();
        private readonly Dictionary<string, IReadOnlyList<string>> _valueNames = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, IReadOnlyList<string>> _subKeyNames = new(StringComparer.OrdinalIgnoreCase);

        public void SetString(string key, string name, string val) => _strings[(key.ToUpperInvariant(), name.ToUpperInvariant())] = val;
        public void SetNumber(string key, string name, long val) => _numbers[(key.ToUpperInvariant(), name.ToUpperInvariant())] = val;
        public void DenyNumber(string key, string name) => _deniedNumbers.Add((key.ToUpperInvariant(), name.ToUpperInvariant()));
        public void SetValueNames(string key, IReadOnlyList<string> names) => _valueNames[key] = names;
        public void SetSubKeyNames(string key, IReadOnlyList<string> names) => _subKeyNames[key] = names;

        public ReaderResult<string?> ReadString(RegistryHive h, RegistryView v, string key, string name) =>
            _strings.TryGetValue((key.ToUpperInvariant(), name.ToUpperInvariant()), out var val)
                ? ReaderResult<string?>.Ok(val) : ReaderResult<string?>.NotAvailable();

        public ReaderResult<long?> ReadNumber(RegistryHive h, RegistryView v, string key, string name)
        {
            var k = (key.ToUpperInvariant(), name.ToUpperInvariant());
            if (_deniedNumbers.Contains(k)) return ReaderResult<long?>.Denied();
            return _numbers.TryGetValue(k, out var val) ? ReaderResult<long?>.Ok(val) : ReaderResult<long?>.NotAvailable();
        }

        public ReaderResult<byte[]?> ReadBytes(RegistryHive h, RegistryView v, string key, string name) => ReaderResult<byte[]?>.NotAvailable();
        public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive h, RegistryView v, string key) =>
            _subKeyNames.TryGetValue(key, out var list) ? ReaderResult<IReadOnlyList<string>>.Ok(list) : ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
        public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive h, RegistryView v, string key) =>
            _valueNames.TryGetValue(key, out var list) ? ReaderResult<IReadOnlyList<string>>.Ok(list) : ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
    }
}
