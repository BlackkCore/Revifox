using System.Runtime.InteropServices;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Revifox.Catalog;
using Revifox.Updater;

return NativeVerifier.Run(args);

internal static partial class NativeVerifier
{
    public static int Run(string[] args)
    {
        if (RuntimeFeature.IsDynamicCodeSupported || !SetDefaultDllDirectories(0x800))
        {
            Console.Error.WriteLine("Refused: use the published native verifier with system-only DLL resolution.");
            return 1;
        }

#if !REVIFOX_VERIFIER_PRODUCTION
        Action<string>? interruption = null;
#endif
#if REVIFOX_INSTALL_INTERRUPTION_LAB
        if (args is [.., "--interrupt-at", "pending" or "retired" or "published" or "removed-files"])
        {
            var requested = args[^1];
            interruption = reached =>
            {
                if (requested != reached) return;
                Console.WriteLine("DevelopmentLabOnly interrupted " + reached);
                Console.Out.Flush();
                Environment.Exit(86);
            };
            args = args[..^2];
        }
#endif
#if REVIFOX_VERIFIER_PRODUCTION
        if (args is ["remove"])
        {
            try
            {
                var removed = ProtectedNativeInstall.RunProductionRemoval(ReadEmbeddedRoot("Revifox.Release.spki"));
                Console.WriteLine($"Revifox remove {removed.Stage} {removed.ReleaseVersion} {removed.FeatureName} {removed.PackageSha256}");
                return 0;
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException
                or ArgumentException or InvalidOperationException or System.Text.Json.JsonException)
            {
                Console.Error.WriteLine("Refused: " + ex.Message);
                return 1;
            }
        }
        if (args is ["update", var source, "--from-app"])
        {
            var exit = Run(["update", source]);
            Console.WriteLine(exit == 0 ? "Revifox was updated. You can open it again." : "The update did not finish. Revifox was not replaced by anything unverified.");
            Console.WriteLine("Press Enter to close this window.");
            _ = Console.ReadLine();
            return exit;
        }
        if (args is ["update", var source2])
        {
            try
            {
                var updated = ProtectedNativeInstall.RunProductionUpdate(source2, ReadEmbeddedRoot("Revifox.Release.spki"), ReadEmbeddedRoot("Revifox.Catalog.spki"));
                Console.WriteLine($"Revifox update {updated.Stage} {updated.ReleaseVersion} {updated.FeatureName} {updated.PackageSha256}");
                return 0;
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException
                or ArgumentException or InvalidOperationException or PlatformNotSupportedException or System.Text.Json.JsonException)
            {
                Console.Error.WriteLine("Refused: " + ex.Message);
                return 1;
            }
        }
#endif
        if (args is not [var verb, var profile, var bundle, var checkpoint] || verb is not ("verify" or "check" or "install" or "repair" or "uninstall" or "recover")
            || profile is not ("full" or "helper"))
        {
            Console.Error.WriteLine("Usage: Revifox.NativeInstall <verify|check|install|repair|uninstall|recover> <full|helper> <protected bundle directory> <independently pinned checkpoint SHA-256>");
            return 2;
        }

        try
        {
            var action = Enum.Parse<NativeInstallAction>(verb, ignoreCase: true);
            var feature = profile == "full" ? InnerPayloadManifestV1.FullFeatureName : InnerPayloadManifestV1.MinimalHelperFeatureName;
#if REVIFOX_VERIFIER_PRODUCTION
            var result = ProtectedNativeInstall.RunProduction(action, feature, bundle, checkpoint,
                ReadEmbeddedRoot("Revifox.Release.spki"), ReadEmbeddedRoot("Revifox.Catalog.spki"));
            const string label = "Revifox";
#else
            var result = ProtectedNativeInstall.RunDevelopment(action, feature, bundle, checkpoint,
                ReadEmbeddedRoot("Revifox.Lab.Release.spki"), ReadEmbeddedRoot("Revifox.Lab.Catalog.spki"), interruption);
            const string label = "DevelopmentLabOnly";
#endif
            var status = action == NativeInstallAction.Verify ? "VerifiedInput" : result.Stage.ToString();
            Console.WriteLine($"{label} {verb} {status} {result.ReleaseVersion} {result.FeatureName} {result.PackageSha256}");
            return 0;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException
            or ArgumentException or InvalidOperationException or PlatformNotSupportedException or System.Text.Json.JsonException)
        {
            Console.Error.WriteLine("Refused: " + ex.Message);
            return 1;
        }
    }

    private static byte[] ReadEmbeddedRoot(string name)
    {
        using var root = typeof(NativeVerifier).Assembly.GetManifestResourceStream(name);
        if (root is null || root.Length is < 64 or > 256)
            throw new InvalidOperationException("This verifier build has no reviewed root pins.");
        var bytes = new byte[(int)root.Length];
        root.ReadExactly(bytes);
        return bytes;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetDefaultDllDirectories(uint flags);
}
