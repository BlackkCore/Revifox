using System.Text.RegularExpressions;

namespace Revifox.Core.Tests.Startup;

public sealed class StartupTargetTokenTests
{
    private static readonly Regex IdShape = new(@"^[A-Za-z0-9][A-Za-z0-9._-]*\z");

    [Theory]
    [InlineData("OneDrive")]
    [InlineData("My App (x86) é中")]
    [InlineData("..\evil path/with:colon")]
    public void Token_fits_the_target_id_charset_and_length(string name)
    {
        foreach (var scope in Enum.GetValues<RunScope>())
        {
            var token = StartupTargetToken.For(scope, name);
            Assert.Matches(IdShape, token);
            Assert.DoesNotContain("..", token);
            Assert.True(token.Length <= StartupTargetToken.MaxLength);
            Assert.Equal(scope, StartupTargetToken.ScopeOf(token));
        }
    }

    [Fact]
    public void Same_name_in_two_scopes_gives_two_tokens_and_the_name_is_case_insensitive()
    {
        Assert.NotEqual(StartupTargetToken.For(RunScope.CurrentUser, "Foo"), StartupTargetToken.For(RunScope.Machine64, "Foo"));
        Assert.Equal(StartupTargetToken.For(RunScope.CurrentUser, "Foo"), StartupTargetToken.For(RunScope.CurrentUser, "FOO"));
        Assert.NotEqual(StartupTargetToken.For(RunScope.CurrentUser, "Foo 1"), StartupTargetToken.For(RunScope.CurrentUser, "Foo-1")); // same slug, different hash
    }

    [Fact]
    public void Only_the_three_run_sources_are_eligible()
    {
        StartupItem Item(StartupSource s, string? pub = null, bool? on = true) => new("x", s, "n", null, on, pub);
        Assert.Equal(StartupEligibility.EligibleRunEntry, StartupEligibilityRules.Classify(Item(StartupSource.RunKeyUser)));
        Assert.Equal(StartupEligibility.EligibleRunEntry, StartupEligibilityRules.Classify(Item(StartupSource.RunKey32)));
        Assert.Equal(StartupEligibility.ExplainedOnly, StartupEligibilityRules.Classify(Item(StartupSource.StartupFolderUser)));
        Assert.Equal(StartupEligibility.ExplainedOnly, StartupEligibilityRules.Classify(Item(StartupSource.ScheduledTaskLogon)));
        Assert.Equal(StartupEligibility.MicrosoftPublisher, StartupEligibilityRules.Classify(Item(StartupSource.RunKeyMachine, "Microsoft Corporation")));
        Assert.Equal(StartupEligibility.AlreadyDisabled, StartupEligibilityRules.Classify(Item(StartupSource.RunKeyMachine, null, on: false)));
    }
}
