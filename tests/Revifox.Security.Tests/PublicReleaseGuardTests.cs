using System.Diagnostics;
using System.Runtime.CompilerServices;
using Revifox.Engine.Host;

namespace Revifox.Security.Tests;

public sealed class PublicReleaseGuardTests
{
    private static string Repo([CallerFilePath] string here = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", ".."));

    /// <summary>
    /// The source holds `= true` in the candidate branch and `= false` in the shipping one, so only a compile can say which ships.
    /// After the pin commit the shipping value is true and the same build must succeed.
    /// </summary>
    [Fact]
    public async Task Production_packaging_refuses_to_compile_while_production_trust_is_off()
    {
        var release = File.ReadAllText(Path.Combine(Repo(), "tools", "packaging", "build-release.ps1"));
        // The outer @( ) matters: without it a single option is splatted one letter at a time.
        Assert.Contains("$hostPins = @(if ($rehearsal)", release);
        Assert.Contains("else { '-p:RevifoxPublicRelease=true' })", release);
        Assert.Contains("@version -p:NativeHost=true -p:ProductionRelease=true -p:DebugType=none -p:DebugSymbols=false @hostPins", release);

        var output = Path.Combine(Path.GetTempPath(), "revifox-public-release-" + Guid.NewGuid().ToString("N"));
        try
        {
            var start = new ProcessStartInfo("dotnet") { WorkingDirectory = Repo(), RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var arg in new[] { "build", Path.Combine("src", "Revifox.Engine.Host"), "-c", "Release", "-p:RevifoxPublicRelease=true", "--artifacts-path", output, "--disable-build-servers" })
                start.ArgumentList.Add(arg);
            using var build = Process.Start(start)!;
            var log = build.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
            var errors = build.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
            await build.WaitForExitAsync(TestContext.Current.CancellationToken);
            var text = await log + await errors;

            // Read as data: as a const in this expression the compiler would call one branch unreachable.
            if ((bool)typeof(EngineHostTrustConfig).GetField(nameof(EngineHostTrustConfig.ProductionFirstTrustAccepted))!.GetRawConstantValue()!)
                Assert.True(build.ExitCode == 0, text);
            else
            {
                Assert.NotEqual(0, build.ExitCode);
                Assert.Matches(@"EngineHostTrustConfig\.cs\(\d+,\d+\): error CS0031", text);
            }
        }
        finally
        {
            if (Directory.Exists(output)) Directory.Delete(output, recursive: true);
        }
    }
}
