using Revifox.Core;

namespace Revifox.Diagnostics;

internal sealed class FakeIdleGate(params IdleDecision[] answers) : IIdleGate
{
    private int _calls;
    public int Calls => _calls;
    public IdleDecision Check(CancellationToken ct = default) => answers[Math.Min(_calls++, answers.Length - 1)];
}

internal sealed class FakeLauncher(Func<string, int, ProcessOutcome> respond) : IProcessLauncher
{
    private readonly Dictionary<string, int> _perArg = [];
    public List<string> Paths { get; } = [];
    public int Calls => Paths.Count;

    public ProcessOutcome Run(string exePath, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default)
    {
        Paths.Add(exePath);
        var arg = args.Single();
        var n = _perArg.GetValueOrDefault(arg);
        _perArg[arg] = n + 1;
        return respond(arg, n);
    }
}

public class ProbeRunnerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "RevifoxDiagTests-" + Guid.NewGuid().ToString("N"));

    public ProbeRunnerTests()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, ProbeRunner.ExeName), "not a real exe, a fake launcher never runs it");
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static ProcessOutcome Ok(double ms, double? p95 = null) => new(true, false, 0, p95 is { } p ? $"ms={ms:F3} p95ms={p:F3}\n".Replace(',', '.') : $"ms={ms:F3}\n".Replace(',', '.'));

    // Call 0 of each probe is the warm-up and is deliberately absurd: it must never reach a median.
    private static ProcessOutcome Normal(string arg, int n) => n == 0 ? Ok(99999, 99999) : arg switch
    {
        "start" => Ok(20 + n),
        "window" => Ok(5 + n),
        _ => Ok(200 + n, 0.1 * n),
    };

    [Fact]
    public void Runs_six_times_per_probe_discards_the_warm_up_and_takes_medians()
    {
        var launcher = new FakeLauncher(Normal);
        var r = new ProbeRunner(launcher, new FakeIdleGate(IdleDecision.Idle), _dir).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ProbeRunStatus.Ok, r.Status);
        Assert.Equal(18, launcher.Calls);
        Assert.Equal(23, r.Start!.Median); // runs 1..5 -> 21..25
        Assert.Equal(8, r.Window!.Median);
        Assert.Equal(203, r.File!.Median);
        Assert.Equal(0.3, r.ReadP95Ms!.Median, 6);
        Assert.Equal(5, r.Start.Samples);
        Assert.All(launcher.Paths, p => Assert.Equal(Path.Combine(_dir, ProbeRunner.ExeName), p));
    }

    [Fact]
    public void Missing_exe_is_reported_and_nothing_is_started()
    {
        var empty = Path.Combine(_dir, "empty");
        Directory.CreateDirectory(empty);
        var launcher = new FakeLauncher(Normal);
        var idle = new FakeIdleGate(IdleDecision.Idle);
        var r = new ProbeRunner(launcher, idle, empty).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ProbeRunStatus.ProbeMissing, r.Status);
        Assert.Equal(0, launcher.Calls);
    }

    [Theory]
    [InlineData(IdleDecision.Busy)]
    [InlineData(IdleDecision.Unknown)]
    public void Not_confirmed_idle_means_no_probe_is_started(IdleDecision decision)
    {
        var launcher = new FakeLauncher(Normal);
        var r = new ProbeRunner(launcher, new FakeIdleGate(decision), _dir).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ProbeRunStatus.NotIdle, r.Status);
        Assert.Equal(0, launcher.Calls);
        Assert.Null(r.Start);
    }

    [Fact]
    public void A_PC_that_became_busy_during_the_run_gives_no_result()
    {
        var r = new ProbeRunner(new FakeLauncher(Normal), new FakeIdleGate(IdleDecision.Idle, IdleDecision.Busy), _dir).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ProbeRunStatus.NotIdle, r.Status);
        Assert.Null(r.Start);
        Assert.Null(r.File);
    }

    [Fact]
    public void Two_failed_runs_of_five_still_give_a_median_of_the_other_three()
    {
        var launcher = new FakeLauncher((arg, n) => arg == "window" && n is 1 or 2 ? new ProcessOutcome(true, true, -1, "") : Normal(arg, n));
        var r = new ProbeRunner(launcher, new FakeIdleGate(IdleDecision.Idle), _dir).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ProbeRunStatus.Ok, r.Status);
        Assert.Equal(3, r.Window!.Samples);
    }

    [Theory]
    [InlineData("timeout")]
    [InlineData("exit2")]
    [InlineData("garbage")]
    public void Three_failed_runs_of_five_make_that_probe_missing(string failure)
    {
        ProcessOutcome Bad() => failure switch
        {
            "timeout" => new(true, true, -1, ""),
            "exit2" => new(true, false, 2, "error=window"),
            _ => new(true, false, 0, "hello"),
        };
        var launcher = new FakeLauncher((arg, n) => arg == "window" && n >= 1 && n <= 3 ? Bad() : Normal(arg, n));
        var r = new ProbeRunner(launcher, new FakeIdleGate(IdleDecision.Idle), _dir).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ProbeRunStatus.Failed, r.Status);
        Assert.Equal(ProbeKind.Window, r.Failed);
        Assert.Null(r.Start); // an incomplete set is never partly reported
    }

    [Fact]
    public void A_probe_that_cannot_start_stops_at_once()
    {
        var launcher = new FakeLauncher((_, _) => new ProcessOutcome(false, false, -1, ""));
        var r = new ProbeRunner(launcher, new FakeIdleGate(IdleDecision.Idle), _dir).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ProbeRunStatus.Failed, r.Status);
        Assert.Equal(1, launcher.Calls);
    }

    [Fact]
    public void File_probe_runs_without_read_latency_are_not_valid()
    {
        var launcher = new FakeLauncher((arg, n) => arg == "file" && n >= 1 ? Ok(200) : Normal(arg, n));
        var r = new ProbeRunner(launcher, new FakeIdleGate(IdleDecision.Idle), _dir).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ProbeRunStatus.Failed, r.Status);
        Assert.Equal(ProbeKind.File, r.Failed);
    }

    [Theory]
    [InlineData(new double[] { 2, 3, 4 }, IdleDecision.Idle)]
    [InlineData(new double[] { 2, 60, 80 }, IdleDecision.Busy)]
    [InlineData(new double[] { 25, 25, 25 }, IdleDecision.Idle)]
    [InlineData(new double[] { }, IdleDecision.Unknown)]
    public void Idle_rule_uses_the_median_cpu(double[] samples, IdleDecision expected) => Assert.Equal(expected, IdleRule.Decide(samples));
}
