using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Host;

namespace Revifox.Security.Tests;

/// <summary>The protected approval screen speaks ONE language (the app's); every canonical value must still appear exactly, in either language.</summary>
public sealed class ProtectedConsentTextTests
{
    private static AuthorizedPlanV1 Plan() => new()
    {
        TransactionId = "tx-123", ConnectionNonce = "n", ActionKind = AuthorizedPlanActionKind.ApplyBatch,
        RequesterSid = "S-1-5-21-1", RequesterLogonId = "0:1", RequesterSessionId = 1, TargetAccountSid = "S-1-5-21-2", ElevatedActorSid = "S-1-5-21-3",
        ReleaseEpoch = 1, CatalogEpoch = 1, PolicyEpoch = 1, CatalogDigest = "c", OrderedPlanDigest = "d", CreatedAtUnix = 1, ExpiresAtUnix = 2,
        Items = [new AuthorizedPlanItem("entry", @"HKCU\Software\Example\Value", "S-1-5-21-2", "set-dword 0", "1", "0", "fp", Reversibility.NotReversible,
            RequiresReboot: true, OpIndex: 0, OperationIdentity: "entry[0]:set-dword 0")],
    };

    private static readonly string[] Canonical = ["S-1-5-21-1", "S-1-5-21-2", "S-1-5-21-3", "tx-123", "set-dword 0", @"HKCU\Software\Example\Value"];

    [Fact]
    public void English_text_is_English_only_and_keeps_every_canonical_value_verbatim()
    {
        var text = ProtectedDesktopConsentGate.DescribePlan(Plan(), ConsentLanguage.English);

        foreach (var exact in Canonical.Concat(["Apply changes", "Requester: ", "cannot be undone", "Restart required: Yes", "Current: ", "Planned: "]))
            Assert.Contains(exact, text, StringComparison.Ordinal);
        Assert.DoesNotContain(text, c => c is >= '؀' and <= 'ۿ');
        foreach (var raw in new[] { "ApplyBatch", "NotReversible" }) Assert.DoesNotContain(raw, text, StringComparison.Ordinal);   // no enum names on the screen
        Assert.Equal(text, ProtectedDesktopConsentGate.DescribePlan(Plan()));
    }

    [Fact]
    public void Persian_text_is_Persian_only_and_keeps_every_canonical_value_verbatim()
    {
        var text = ProtectedDesktopConsentGate.DescribePlan(Plan(), ConsentLanguage.Persian);

        foreach (var exact in Canonical.Concat(["اعمال تغییرات", "درخواست‌کننده: ", "قابل بازگردانی نیست", "نیاز به ری‌استارت: بله"]))
            Assert.Contains(exact, text, StringComparison.Ordinal);
        foreach (var english in new[] { "Requester", "Target account", "Transaction", "Restart required", "Recovery", "Current" })
            Assert.DoesNotContain(english, text, StringComparison.Ordinal);
    }
}

/// <summary>Review minors: display-only escaping and isolation, full English wording, duplicate singleton launch arguments, explicit consent outcomes.</summary>
public sealed class ConsentMinorFindingsTests
{
    [Theory]
    [InlineData("\u202E", "<U+202E>")]
    [InlineData("\u2066", "<U+2066>")]
    [InlineData("\u200F", "<U+200F>")]
    [InlineData("\u061C", "<U+061C>")]
    [InlineData("\u0007", "<U+0007>")]
    [InlineData("\u0085", "<U+0085>")]
    [InlineData("\n", "<U+000A>")]
    public void Control_and_bidi_characters_in_a_value_are_shown_as_visible_markers(string raw, string shown) =>
        Assert.Equal("a" + shown + "b", ProtectedDesktopConsentGate.Escape("a" + raw + "b"));

    [Fact]
    public void Ordinary_text_including_Persian_letters_is_not_altered_and_the_plan_itself_is_never_touched()
    {
        Assert.Equal("سلام HKCU\\Software\\x", ProtectedDesktopConsentGate.Escape("سلام HKCU\\Software\\x"));
        var plan = new AuthorizedPlanV1
        {
            TransactionId = "tx\u202E1", ConnectionNonce = "n", ActionKind = AuthorizedPlanActionKind.RevertAll, RequesterSid = "S-1", RequesterLogonId = "0:1", RequesterSessionId = 1,
            TargetAccountSid = "S-1", ElevatedActorSid = "S-1", ReleaseEpoch = 1, CatalogEpoch = 1, PolicyEpoch = 1, CatalogDigest = "c", OrderedPlanDigest = "d", CreatedAtUnix = 1, ExpiresAtUnix = 2,
            Items = [new AuthorizedPlanItem("e", "k\u202E", "S-1", "x\u2066y", "b", "a", "fp", Reversibility.Reversible, false, 0, "e[0]")],
        };
        var text = ProtectedDesktopConsentGate.DescribePlan(plan, ConsentLanguage.English);
        Assert.DoesNotContain('\u202E', text);
        Assert.Contains("<U+202E>", text, StringComparison.Ordinal);
        Assert.Equal("tx\u202E1", plan.TransactionId);   // canonical data is unaltered
        Assert.Contains("Undo all changes", text, StringComparison.Ordinal);
        Assert.Contains("can be undone", text, StringComparison.Ordinal);
        Assert.DoesNotContain("RevertAll", text, StringComparison.Ordinal);
        // Every value sits between left-to-right marks, and no isolate character (the edit control would draw it as a box).
        Assert.Contains("\u200Etx<U+202E>1\u200E", text, StringComparison.Ordinal);
        Assert.DoesNotContain(text, ch => ch is >= '\u2066' and <= '\u2069');
    }

    [Theory]
    [InlineData("--pipe", "x", "--pipe", "y")]
    [InlineData("--user-sid", "S-1-5-18", "--user-sid", "S-1-5-18")]
    [InlineData("--dry-run", "--apply")]
    public void A_repeated_singleton_option_is_refused_not_last_wins(params string[] args)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var ok = true;
        foreach (var a in args) ok &= EngineHostRunner.FirstOccurrence(seen, a);
        Assert.False(ok);
        Assert.True(EngineHostRunner.FirstOccurrence(new HashSet<string>(), "--pipe"));
    }

    [Fact]
    public void Each_non_approval_keeps_its_own_outcome_and_only_Approved_is_approved()
    {
        var plan = new AuthorizedPlanV1
        {
            TransactionId = "t", ConnectionNonce = "n", ActionKind = AuthorizedPlanActionKind.ApplyBatch, RequesterSid = "S-1", RequesterLogonId = "0:1", RequesterSessionId = 1,
            TargetAccountSid = "S-1", ElevatedActorSid = "S-1", ReleaseEpoch = 1, CatalogEpoch = 1, PolicyEpoch = 1, CatalogDigest = "c", OrderedPlanDigest = "d", CreatedAtUnix = 1, ExpiresAtUnix = 2, Items = [],
        };
        var now = DateTimeOffset.UnixEpoch;
        Assert.Equal(ConsentOutcome.Approved, ProtectedConsentReceipt.Approve(plan, now).Outcome);
        Assert.Equal(ConsentOutcome.Denied, ProtectedConsentReceipt.Deny(plan, "no", now).Outcome);
        Assert.Equal(ConsentOutcome.Expired, ProtectedConsentReceipt.Expire(plan, "late", now).Outcome);
        Assert.Equal(ConsentOutcome.Unavailable, ProtectedConsentReceipt.Failed(plan, "x", now).Outcome);
        foreach (var r in new[] { ProtectedConsentReceipt.Deny(plan, "no", now), ProtectedConsentReceipt.Expire(plan, "late", now), ProtectedConsentReceipt.Failed(plan, "x", now) })
            Assert.False(r.Approved);
    }
}
