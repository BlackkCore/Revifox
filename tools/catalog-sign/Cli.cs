using System.Globalization;
using System.Text;
using Revifox.Catalog;

namespace Revifox.CatalogSign;

/// <summary>
/// Thin command-line front end over <see cref="CatalogSigner"/>; an offline release-machine tool, never shipped, never run by the app.
/// Usage: catalog-sign keygen | keylist | manifest | timestamp | revocations | verify, each with --name value options (see Usage).
/// Output files are created with CreateNew (never overwritten). Private keys are refused inside a git working tree.
/// </summary>
public static class Cli
{
    public const string Usage = """
        catalog-sign keygen      --private <pem-out> --public <hex-out>
        catalog-sign assemble    --entries <dir> --version N --out <catalog.json>
        catalog-sign keylist    --root-key <pem> --catalog-public <hex-file> --version N --not-before UNIX --expires UNIX --out <file>
        catalog-sign manifest    --catalog-key <pem> --catalog <catalog.json> [--artifact <file>]... --out <file>
        catalog-sign timestamp   --catalog-key <pem> --manifest <file> --revocations-version N --issued UNIX --expires UNIX --out <file>
        catalog-sign revocations --catalog-key <pem> --version N --entry <id>:<Unsafe|Broken|Superseded|Incompatible>:<StopOffering|RecommendUndo>... --out <file>
        catalog-sign verify      --dir <release-dir> --root-public <hex-file> --engine MAJOR.MINOR.PATCH --now UNIX
        Release dir files: keylist.json manifest.json [timestamp.json] [revocations.json] catalog.json [other artifacts].
        """;

    public static int Run(string[] args, TextWriter output, TextWriter error)
    {
        try
        {
            if (args.Length == 0) throw new SigningException("No command.\n" + Usage);
            var o = Options.Parse(args.AsSpan(1));
            switch (args[0])
            {
                case "keygen":
                    {
                        var (priv, pub) = CatalogSigner.GenerateKeyPair();
                        var privPath = o.One("private");
                        if (InsideGitWorkTree(privPath)) throw new SigningException("Refusing to write a private key inside a git working tree.");
                        WriteNew(privPath, Encoding.ASCII.GetBytes(priv));
                        WriteNew(o.One("public"), Encoding.ASCII.GetBytes(pub + "\n"));
                        output.WriteLine("Key pair written. Keep the private key offline; never commit it.");
                        return 0;
                    }
                case "assemble":
                    WriteNew(o.One("out"), CatalogSigner.Assemble(o.One("entries"), o.Long("version")));
                    return Done(output);
                case "keylist":
                    WriteNew(o.One("out"), CatalogSigner.SignKeyList(File.ReadAllText(o.One("root-key")), ReadHex(o.One("catalog-public")), o.Long("version"), o.Long("not-before"), o.Long("expires")));
                    return Done(output);
                case "manifest":
                    {
                        var extra = new Dictionary<string, byte[]>(StringComparer.Ordinal);
                        foreach (var a in o.Many("artifact")) extra[Path.GetFileName(a)] = File.ReadAllBytes(a);
                        WriteNew(o.One("out"), CatalogSigner.SignManifest(File.ReadAllText(o.One("catalog-key")), File.ReadAllBytes(o.One("catalog")), extra));
                        return Done(output);
                    }
                case "timestamp":
                    WriteNew(o.One("out"), CatalogSigner.SignTimestamp(File.ReadAllText(o.One("catalog-key")), File.ReadAllBytes(o.One("manifest")), o.Long("revocations-version"), o.Long("issued"), o.Long("expires")));
                    return Done(output);
                case "revocations":
                    WriteNew(o.One("out"), CatalogSigner.SignRevocations(File.ReadAllText(o.One("catalog-key")), o.Long("version"), [.. o.Many("entry").Select(ParseEntry)]));
                    return Done(output);
                case "verify":
                    return Verify(o, output);
                default:
                    throw new SigningException("Unknown command '" + args[0] + "'.\n" + Usage);
            }
        }
        catch (Exception ex) when (ex is SigningException or IOException or UnauthorizedAccessException or FormatException or OverflowException)
        {
            error.WriteLine("error: " + ex.Message);
            return 1;
        }
    }

    private static int Done(TextWriter output)
    {
        output.WriteLine("ok");
        return 0;
    }

    private static int Verify(Options o, TextWriter output)
    {
        var dir = o.One("dir");
        string[] fixedNames = [CatalogFiles.KeyList, CatalogFiles.Manifest, CatalogFiles.Timestamp, CatalogFiles.Revocations];
        byte[]? Opt(string n) => File.Exists(Path.Combine(dir, n)) ? File.ReadAllBytes(Path.Combine(dir, n)) : null;
        var artifacts = Directory.EnumerateFiles(dir).Select(Path.GetFileName).Where(n => n is not null && !fixedNames.Contains(n)).ToDictionary(n => n!, n => File.ReadAllBytes(Path.Combine(dir, n!)), StringComparer.Ordinal);
        var bundle = new CatalogBundle(Opt(CatalogFiles.KeyList) ?? throw new SigningException("keylist.json is missing."), Opt(CatalogFiles.Manifest) ?? throw new SigningException("manifest.json is missing."),
            Opt(CatalogFiles.Timestamp), Opt(CatalogFiles.Revocations), artifacts);
        var r = CatalogVerifier.Verify(bundle, VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(o.Long("now")), o.One("engine"), Convert.FromHexString(ReadHex(o.One("root-public"))));
        foreach (var w in r.Warnings) output.WriteLine("warning: " + w);
        output.WriteLine($"{r.Status}: {r.Reason}" + (r.LintCodes.Count > 0 ? " (" + string.Join(", ", r.LintCodes) + ")" : ""));
        return r.IsAccepted ? 0 : 2;
    }

    private static RevocationEntry ParseEntry(string s)
    {
        var p = s.Split(':');
        if (p.Length != 3 || !Enum.TryParse<RevocationReason>(p[1], out var reason) || !Enum.TryParse<RevocationAction>(p[2], out var action) || !Enum.IsDefined(reason) || !Enum.IsDefined(action))
            throw new SigningException("Bad --entry '" + s + "', expected id:Reason:Action.");
        return new RevocationEntry { EntryId = p[0], Reason = reason, Action = action };
    }

    private static string ReadHex(string path) => File.ReadAllText(path).Trim();

    private static void WriteNew(string path, byte[] data)
    {
        using var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        fs.Write(data);
    }

    private static bool InsideGitWorkTree(string path)
    {
        for (var d = new DirectoryInfo(Path.GetDirectoryName(Path.GetFullPath(path)) ?? "."); d is not null; d = d.Parent)
            if (Directory.Exists(Path.Combine(d.FullName, ".git")) || File.Exists(Path.Combine(d.FullName, ".git"))) return true;
        return false;
    }

    private sealed class Options
    {
        private readonly Dictionary<string, List<string>> _v = new(StringComparer.Ordinal);

        public static Options Parse(ReadOnlySpan<string> a)
        {
            var o = new Options();
            if (a.Length % 2 != 0) throw new SigningException("Options come in --name value pairs.");
            for (var i = 0; i < a.Length; i += 2)
            {
                if (!a[i].StartsWith("--", StringComparison.Ordinal)) throw new SigningException("Expected --name, found '" + a[i] + "'.");
                var k = a[i][2..];
                if (!o._v.TryGetValue(k, out var list)) o._v[k] = list = [];
                list.Add(a[i + 1]);
            }
            return o;
        }

        public string One(string k) => _v.TryGetValue(k, out var l) && l.Count == 1 ? l[0] : throw new SigningException("Need exactly one --" + k + ".");
        public IReadOnlyList<string> Many(string k) => _v.TryGetValue(k, out var l) ? l : [];
        public long Long(string k) => long.Parse(One(k), NumberStyles.None, CultureInfo.InvariantCulture);
    }
}
