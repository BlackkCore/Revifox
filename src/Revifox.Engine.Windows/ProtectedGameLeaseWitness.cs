using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Revifox.Core;

namespace Revifox.Engine.Windows;

/// <summary>Machine registry freshness witness, outside Revifox's file backups and data tree.</summary>
[SupportedOSPlatform("windows")]
public sealed class ProtectedGameLeaseWitness : IGameLeaseWitness
{
    private const string KeyName = "RevifoxLeaseWitness";
    private const string ValueName = "SnapshotMacV1";

    public byte[]? Read()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var software = OpenProtectedSoftware(machine, writable: false);
        using var key = software.OpenSubKey(KeyName, writable: false);
        if (key is null) return null;
        AuditKey(key, witness: true);
        var value = key.GetValue(ValueName);
        if (value is null && !key.GetValueNames().Contains(ValueName, StringComparer.OrdinalIgnoreCase)) return null;
        if (value is not byte[] { Length: 32 } mac || key.GetValueKind(ValueName) != RegistryValueKind.Binary)
            throw new InvalidDataException("Invalid gaming lease registry witness.");
        return mac;
    }

    public void Commit(byte[] inventoryMac)
    {
        if (inventoryMac.Length != 32) throw new ArgumentException("Expected a SHA-256 MAC.", nameof(inventoryMac));
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var software = OpenProtectedSoftware(machine, writable: true);
        using var key = software.OpenSubKey(KeyName, writable: true) ?? CreateProtectedKey(software.Handle);
        AuditKey(key, witness: true);
        key.SetValue(ValueName, inventoryMac, RegistryValueKind.Binary);
        if (RegFlushKey(key.Handle) != 0 || key.GetValue(ValueName) is not byte[] saved || !saved.AsSpan().SequenceEqual(inventoryMac))
            throw new IOException("Gaming lease witness readback disagrees with the committed MAC.");
    }

    private static RegistryKey OpenProtectedSoftware(RegistryKey machine, bool writable)
    {
        var software = machine.OpenSubKey("SOFTWARE", writable ? RegistryKeyPermissionCheck.ReadWriteSubTree : RegistryKeyPermissionCheck.ReadSubTree,
            writable ? RegistryRights.ReadKey | RegistryRights.CreateSubKey : RegistryRights.ReadKey)
            ?? throw new UnauthorizedAccessException("Machine registry SOFTWARE boundary is missing.");
        try { AuditKey(software, witness: false); return software; }
        catch { software.Dispose(); throw; }
    }

    private static RegistryKey CreateProtectedKey(SafeRegistryHandle parent)
    {
        var descriptor = new RawSecurityDescriptor("O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)");
        var bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            var attributes = new SecurityAttributes { Size = Marshal.SizeOf<SecurityAttributes>(), Descriptor = pinned.AddrOfPinnedObject() };
            var error = RegCreateKeyEx(parent, KeyName, 0, null, 0, 0xF003F, ref attributes, out var key, out _);
            if (error == 0) return RegistryKey.FromHandle(key, RegistryView.Registry64);
            key?.Dispose();
            throw new UnauthorizedAccessException($"Could not provision the protected gaming lease witness (Win32 {error}).");
        }
        finally { pinned.Free(); }
    }

    private static void AuditKey(RegistryKey key, bool witness)
    {
        var size = 0;
        const uint ownerAndDacl = 5;
        if (RegGetKeySecurity(key.Handle, ownerAndDacl, null, ref size) != 122 || size is < 20 or > 65536)
            throw new UnauthorizedAccessException("Could not inspect the gaming lease registry security descriptor.");
        var bytes = new byte[size];
        if (RegGetKeySecurity(key.Handle, ownerAndDacl, bytes, ref size) != 0
            || !IsProtected(new RawSecurityDescriptor(bytes, 0), witness))
            throw new UnauthorizedAccessException("Gaming lease registry owner or DACL is unsafe.");
    }

    internal static bool IsProtected(RawSecurityDescriptor descriptor, bool witness)
    {
        static bool AdminOrSystem(string? sid) => sid is "S-1-5-18" or "S-1-5-32-544";
        static bool Trusted(string? sid) => AdminOrSystem(sid) || sid == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        if (descriptor.DiscretionaryAcl is not { } dacl || !Trusted(descriptor.Owner?.Value)
            || witness && (!AdminOrSystem(descriptor.Owner?.Value) || !descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected)))
            return false;
        const uint mutations = 0x500D0026;
        foreach (var ace in dacl)
        {
            if (ace.AceFlags.HasFlag(AceFlags.InheritOnly) || ace is QualifiedAce { AceQualifier: AceQualifier.AccessDenied }) continue;
            if (ace is not QualifiedAce { AceQualifier: AceQualifier.AccessAllowed } allow) return false;
            if (!witness && allow.SecurityIdentifier.Value == "S-1-3-0") continue; // CREATOR OWNER placeholder on HKLM\SOFTWARE does not grant access to the key itself.
            if (witness ? !AdminOrSystem(allow.SecurityIdentifier.Value)
                : !Trusted(allow.SecurityIdentifier.Value) && ((uint)allow.AccessMask & mutations) != 0)
                return false;
        }
        return true;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes { public int Size; public nint Descriptor; public int InheritHandle; }

    [DllImport("advapi32.dll", EntryPoint = "RegCreateKeyExW", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RegCreateKeyEx(SafeRegistryHandle parent, string subKey, uint reserved, string? keyClass, uint options,
        uint rights, ref SecurityAttributes attributes, out SafeRegistryHandle result, out uint disposition);

    [DllImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RegGetKeySecurity(SafeRegistryHandle key, uint info, [Out] byte[]? descriptor, ref int size);

    [DllImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RegFlushKey(SafeRegistryHandle key);
}
