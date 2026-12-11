using System.Security.Cryptography;
using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Updater;

/// <summary>RVFX v1 is exactly the concatenation of the signed manifest's ordinally sorted member bytes.</summary>
internal static class NativeInstallPayload
{
    public const string ManifestName = "inner-manifest.json";
    private const string InactiveEngineAssembly = "Revifox.Engine.Host.dll";

    public static IReadOnlyDictionary<string, ClosureMemberV1> Select(InnerPayloadManifestV1 manifest, string feature, long length)
    {
        if (feature is not (InnerPayloadManifestV1.FullFeatureName or InnerPayloadManifestV1.MinimalHelperFeatureName))
            throw new InvalidDataException("Unknown native installation profile.");

        var files = new Dictionary<string, ClosureMemberV1>(StringComparer.OrdinalIgnoreCase);
        var directories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var allDirectories = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        foreach (var member in manifest.ClosureMembers)
        {
            var name = member.RelativeMember;
            if (!IsMemberName(name) || name.Equals(ManifestName, StringComparison.OrdinalIgnoreCase)
                || name.Split('/').Any(segment => segment.Equals(AppPaths.EngineHostExeName + ".local", StringComparison.OrdinalIgnoreCase)
                    || segment.Equals(AppPaths.EngineHostExeName + ".manifest", StringComparison.OrdinalIgnoreCase))
                || Path.GetFileName(name).Equals(AppPaths.EngineHostExeName, StringComparison.OrdinalIgnoreCase) && name != AppPaths.EngineHostExeName
                || Path.GetExtension(name).ToLowerInvariant() is ".msi" or ".mst" or ".msp" or ".ps1" or ".psm1" or ".cmd" or ".bat" or ".vbs" or ".js" or ".wsf"
                || member.Role is ClosureMemberRole.SetupAction or ClosureMemberRole.TaskDefinition || !files.TryAdd(name, member))
                throw new InvalidDataException("Native manifest contains a forbidden file name, alias or executable setup input.");
            for (var split = name.IndexOf('/'); split >= 0; split = name.IndexOf('/', split + 1))
            {
                var prefix = name[..split];
                if (allDirectories.TryGetValue(prefix, out var previous) && previous != prefix)
                    throw new InvalidDataException("Native manifest contains inconsistent directory casing.");
                allDirectories[prefix] = prefix;
                directories.Add(prefix);
            }
            total += member.ByteLength;
        }
        if (total != length || directories.Overlaps(files.Keys))
            throw new InvalidDataException("Native payload length or directory layout disagrees with the manifest.");

        var full = manifest.FeatureSets.SingleOrDefault(f => f.FeatureName == InnerPayloadManifestV1.FullFeatureName);
        var helper = manifest.FeatureSets.SingleOrDefault(f => f.FeatureName == InnerPayloadManifestV1.MinimalHelperFeatureName);
        var active = files.TryGetValue(AppPaths.EngineHostExeName, out var host);
        if (manifest.FeatureSets.Count != 2 || full is null || helper is null || full.MemberNames.Count != files.Count
            || manifest.FeatureSets.SelectMany(f => f.MemberNames).Any(name => !files.TryGetValue(name, out var member) || member.RelativeMember != name)
            || !full.MemberNames.Contains(AppPaths.AppExeName, StringComparer.Ordinal) || helper.MemberNames.Contains(AppPaths.AppExeName, StringComparer.Ordinal)
            || helper.MemberNames.Any(name => name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && name != AppPaths.EngineHostExeName)
            || files[AppPaths.AppExeName].Role != ClosureMemberRole.ProgramBinary
            || (active ? host!.Role != ClosureMemberRole.ProgramBinary || files.ContainsKey(InactiveEngineAssembly)
                    || !helper.MemberNames.Contains(AppPaths.EngineHostExeName, StringComparer.Ordinal)
                    || !helper.MemberNames.Contains(NativeHostImagePolicy.SqliteMember, StringComparer.Ordinal)
                    || files[NativeHostImagePolicy.SqliteMember].Role != ClosureMemberRole.NativeLibrary
                    || files.Keys.Any(name => name != NativeHostImagePolicy.SqliteMember
                        && Path.GetFileName(name).Equals(NativeHostImagePolicy.SqliteMember, StringComparison.OrdinalIgnoreCase))
                : !helper.MemberNames.Contains(InactiveEngineAssembly, StringComparer.Ordinal)
                    || files[InactiveEngineAssembly].Role != ClosureMemberRole.ManagedAssembly))
            throw new InvalidDataException("Full publication requires the desktop entry point and a complete native or inactive helper closure.");

        var selected = feature == InnerPayloadManifestV1.FullFeatureName ? full : helper;
        return selected.MemberNames.ToDictionary(name => name, name => files[name], StringComparer.Ordinal);
    }

    private static bool IsMemberName(string name) => TrustEnvelopeCodec.IsSafeClosureRelativeMember(name)
        && name.Split('/').All(segment => segment.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')
            && !IsDeviceName(segment.Split('.')[0]));

    private static bool IsDeviceName(string name)
    {
        var upper = name.ToUpperInvariant();
        return upper is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
            || upper.Length == 4 && (upper.StartsWith("COM", StringComparison.Ordinal) || upper.StartsWith("LPT", StringComparison.Ordinal))
                && char.IsAsciiDigit(upper[3]);
    }

    public static void Extract(Stream payload, InnerPayloadManifestV1 manifest, IReadOnlyDictionary<string, ClosureMemberV1> selected,
        Func<string, Stream> createMember)
    {
        var buffer = new byte[64 * 1024];
        foreach (var member in manifest.ClosureMembers)
        {
            using var output = selected.ContainsKey(member.RelativeMember) ? createMember(member.RelativeMember) : Stream.Null;
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            for (long remaining = member.ByteLength; remaining > 0;)
            {
                var bytes = buffer.AsSpan(0, (int)Math.Min(remaining, buffer.Length));
                payload.ReadExactly(bytes);
                hash.AppendData(bytes);
                output.Write(bytes);
                remaining -= bytes.Length;
            }
            if (Convert.ToHexStringLower(hash.GetHashAndReset()) != member.Sha256)
                throw new InvalidDataException("Native payload member failed authentication: " + member.RelativeMember);
            if (output is FileStream file) file.Flush(flushToDisk: true);
        }
        if (payload.ReadByte() != -1) throw new InvalidDataException("Unexpected bytes after the last native payload member.");
    }

    public static void VerifyActivationMembers(Stream payload, InnerPayloadManifestV1 manifest)
    {
        long offset = 0;
        foreach (var member in manifest.ClosureMembers)
        {
            if (NativeHostImagePolicy.IsActivationMember(member.RelativeMember))
            {
                if (member.ByteLength is < 512 or > NativeHostImagePolicy.MaxImageBytes)
                    throw new InvalidDataException("Invalid native activation member length.");
                var bytes = new byte[(int)member.ByteLength];
                payload.Position = offset;
                payload.ReadExactly(bytes);
                using var image = new MemoryStream(bytes, writable: false);
                NativeHostImagePolicy.Verify(image, manifest.Architecture, sqlite: member.RelativeMember == NativeHostImagePolicy.SqliteMember);
            }
            offset += member.ByteLength;
        }
        payload.Position = 0;
    }
}
