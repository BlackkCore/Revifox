using System.Reflection;
using System.Text;
using Revifox.Ipc.Contracts;

namespace Revifox.Ipc.Tests;

public class ContractTests
{
    private static readonly string Nonce = Convert.ToBase64String(new byte[32]);

    private static string Json(string body, string kind = "GetStatus") =>
        "{\"kind\":\"" + kind + "\",\"seq\":1,\"nonce\":\"" + Nonce + "\"," + body + "}";

    private static bool Parses(string json) => IpcJson.TryParseRequest(Encoding.UTF8.GetBytes(json), out _);

    [Fact]
    public void Every_request_and_reply_round_trips()
    {
        var req = new IpcRequest
        {
            Kind = RequestKind.ApplyBatch, Seq = 2, Nonce = Nonce,
            ApplyBatch = new ApplyBatchBody
            {
                BatchId = "b1", EntryIds = ["a-b", "c"], ApprovedEntryIds = ["c"],
                Parameters = [new ParameterValue { EntryId = "a-b", OpIndex = 0, Value = 1 }],
            },
        };
        Assert.True(IpcJson.TryParseRequest(IpcJson.Serialize(req), out var back));
        Assert.Equal(req.ApplyBatch!.EntryIds, back!.ApplyBatch!.EntryIds);
        Assert.Equal(1u, back.ApplyBatch.Parameters[0].Value);
        Assert.Null(RequestValidator.Validate(back));

        var reply = new IpcReply
        {
            Kind = ReplyKind.UndoChange, Seq = 3,
            UndoChange = new UndoChangeReply { ChangeId = "b1:0", Verdict = WireUndoVerdict.Conflict, DryRun = true, WorldChanged = false, State = WireChangeState.Conflict, Explanation = "x" },
        };
        Assert.True(IpcJson.TryParseReply(IpcJson.Serialize(reply), out var r2));
        Assert.Equal(WireUndoVerdict.Conflict, r2!.UndoChange!.Verdict);
        // enums are written as exact names
        Assert.Contains("\"Conflict\"", Encoding.UTF8.GetString(IpcJson.Serialize(reply)));
    }

    [Fact]
    public void A_valid_document_parses()
    {
        Assert.True(Parses(Json("\"getStatus\":{}")));
    }

    public static TheoryData<string> BadDocuments() => new()
    {
        // unmapped members (top level, nested, in a body)
        Json("\"getStatus\":{},\"extra\":1"),
        Json("\"getStatus\":{\"batchId\":null,\"command\":\"cmd /c calc\"}"),
        Json("\"getStatus\":{\"path\":\"C:\\\\Windows\"}"),
        // duplicate keys
        """{"kind":"GetStatus","kind":"Hello","seq":1,"nonce":"@N","getStatus":{}}""".Replace("@N", Nonce),
        """{"kind":"GetStatus","seq":1,"seq":2,"nonce":"@N","getStatus":{}}""".Replace("@N", Nonce),
        Json("\"getStatus\":{\"batchId\":\"a\",\"batchId\":\"b\"}"),
        // enum spelling: integer, lower case, unknown, padded
        """{"kind":2,"seq":1,"nonce":"@N","getStatus":{}}""".Replace("@N", Nonce),
        """{"kind":"getstatus","seq":1,"nonce":"@N","getStatus":{}}""".Replace("@N", Nonce),
        """{"kind":"Format","seq":1,"nonce":"@N","getStatus":{}}""".Replace("@N", Nonce),
        """{"kind":"GetStatus ","seq":1,"nonce":"@N","getStatus":{}}""".Replace("@N", Nonce),
        """{"kind":"GetStatus, Cancel","seq":1,"nonce":"@N","getStatus":{}}""".Replace("@N", Nonce),
        // missing / null required members and wrong types
        """{"kind":"GetStatus","nonce":"@N","getStatus":{}}""".Replace("@N", Nonce),
        """{"kind":"GetStatus","seq":1,"getStatus":{}}""".Replace("@N", Nonce),
        """{"kind":"GetStatus","seq":1,"nonce":null,"getStatus":{}}""".Replace("@N", Nonce),
        """{"kind":"GetStatus","seq":"1","nonce":"@N","getStatus":{}}""".Replace("@N", Nonce),
        """{"kind":"GetStatus","seq":1.5,"nonce":"@N","getStatus":{}}""".Replace("@N", Nonce),
        Json("\"cancel\":{}", "Cancel"),
        Json("\"applyBatch\":{\"batchId\":\"a\",\"entryIds\":null,\"approvedEntryIds\":[],\"parameters\":[]}", "ApplyBatch"),
        Json("\"applyBatch\":{\"batchId\":\"a\",\"entryIds\":[\"x\"],\"approvedEntryIds\":[],\"parameters\":[{\"entryId\":\"x\",\"opIndex\":0,\"value\":-1}]}", "ApplyBatch"),
        Json("\"applyBatch\":{\"batchId\":\"a\",\"entryIds\":[\"x\"],\"approvedEntryIds\":[],\"parameters\":[{\"entryId\":\"x\",\"opIndex\":0,\"value\":4294967296}]}", "ApplyBatch"),
        // not an object / trailing content / comments / trailing commas / BOM / empty
        "[]", "null", "\"x\"", "42", "", "   ",
        Json("\"getStatus\":{}") + " {}",
        Json("\"getStatus\":{}") + "x",
        "/* c */ " + Json("\"getStatus\":{}"),
        Json("\"getStatus\":{},"),
        "\uFEFF" + Json("\"getStatus\":{}"),
        // too deep
        Json("\"getStatus\":" + new string('[', 40) + new string(']', 40)),
    };

    [Theory]
    [MemberData(nameof(BadDocuments))]
    public void A_malformed_document_is_a_plain_false_never_an_exception(string json) => Assert.False(Parses(json));

    [Fact]
    public void Invalid_utf8_and_binary_noise_are_rejected()
    {
        Assert.False(IpcJson.TryParseRequest([0xFF, 0xFE, 0x00, 0x7B], out _));
        Assert.False(IpcJson.TryParseRequest(Encoding.UTF8.GetBytes(Json("\"getStatus\":{}"))[..^3], out _));
        var withBadByte = Encoding.UTF8.GetBytes(Json("\"getStatus\":{\"batchId\":\"aaaa\"}"));
        withBadByte[withBadByte.Length - 12] = 0xC0;
        Assert.False(IpcJson.TryParseRequest(withBadByte, out _));
    }

    [Fact]
    public void No_message_member_can_carry_a_path_command_script_or_url_and_none_selects_dry_run()
    {
        // Every string member of a request is an id or the nonce (validated by shape). Pin the exact set so a new free-form field cannot slip in.
        var strings = typeof(IpcRequest).Assembly.GetTypes()
            .Where(t => t.Namespace == "Revifox.Ipc.Contracts" && (t.Name.EndsWith("Body") && t.Name != "ChallengeBody" || t == typeof(IpcRequest) || t == typeof(ParameterValue) || t == typeof(StartupTarget) || t == typeof(GpuTarget) || t == typeof(SafeFixIntent) || t == typeof(RunDeclaration) || t == typeof(RunItem)))
            .SelectMany(t => t.GetProperties(BindingFlags.Public | BindingFlags.Instance).Where(p => p.PropertyType == typeof(string) || p.PropertyType == typeof(IReadOnlyList<string>))
                .Select(p => t.Name + "." + p.Name))
            .Order().ToList();
        Assert.Equal(
            ["ApplyBatchBody.AcceptedWarningEntryIds", "ApplyBatchBody.ApprovedEntryIds", "ApplyBatchBody.BatchId", "ApplyBatchBody.EntryIds", "CancelBody.BatchId", "GetStatusBody.BatchId", "GpuTarget.EntryId", "GpuTarget.Path",
             "IpcRequest.Nonce", "KeepCurrentBody.ChangeId", "ParameterValue.EntryId", "PlanSafeFixesBody.BatchId", "RefreshCatalogBody.KeyList", "RefreshCatalogBody.Revocations", "RefreshCatalogBody.Timestamp", "RevertAllBody.RequestId",
             "RunDeclaration.RunId", "RunItem.EntryId", "RunItem.Key", "RunItem.Path", "RunItem.Token",
             "SafeFixIntent.DismissedKeys", "SafeFixIntent.ProtectedEntryIds", "SafeFixIntent.ProtectedStartupTokens",
             "StartupTarget.EntryId", "StartupTarget.Token", "UndoChangeBody.ChangeId", "UndoRunBody.PlanDigest", "UndoRunBody.RequestId", "UndoRunBody.RunId"], strings);

        var requestMembers = new[] { typeof(IpcRequest), typeof(ApplyBatchBody), typeof(UndoChangeBody), typeof(GetStatusBody), typeof(CancelBody), typeof(HelloBody), typeof(ParameterValue), typeof(PlanSafeFixesBody), typeof(SafeFixIntent), typeof(StartupTarget), typeof(RevertAllBody), typeof(KeepCurrentBody), typeof(RunDeclaration), typeof(RunItem), typeof(UndoRunBody) }
            .SelectMany(t => t.GetProperties().Select(p => p.Name)).ToList();
        // Owner-approved 9 December 2026 (user-selected game GPU targeting, protocol 3): exactly GpuTarget.Path and RunItem.Path carry an untrusted game path that the
        // engine host canonicalizes and decides on itself (GpuExecutablePath, SelectedGameExecutableOpener). Any other member with "Path" in its name is still forbidden.
        var approvedPathMembers = new HashSet<string>(["GpuTarget.Path", "RunItem.Path"]);
        var pathMembers = new[] { typeof(IpcRequest), typeof(ApplyBatchBody), typeof(UndoChangeBody), typeof(GetStatusBody), typeof(CancelBody), typeof(HelloBody), typeof(ParameterValue), typeof(PlanSafeFixesBody), typeof(SafeFixIntent), typeof(StartupTarget), typeof(RevertAllBody), typeof(KeepCurrentBody), typeof(RunDeclaration), typeof(UndoRunBody) }
            .SelectMany(t => t.GetProperties().Select(p => t.Name + "." + p.Name)).Where(n => n.Contains("Path", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.Empty(pathMembers);
        Assert.Equal(approvedPathMembers.Order(), new[] { typeof(GpuTarget), typeof(RunItem) }.SelectMany(t => t.GetProperties().Select(p => t.Name + "." + p.Name)).Where(n => n.Contains("Path", StringComparison.OrdinalIgnoreCase)).Order());
        Assert.DoesNotContain(requestMembers.Where(n => n != "Path"), n => n.Contains("Path", StringComparison.OrdinalIgnoreCase) || n.Contains("Command", StringComparison.OrdinalIgnoreCase)
            || n.Contains("Script", StringComparison.OrdinalIgnoreCase) || n.Contains("Url", StringComparison.OrdinalIgnoreCase)
            || n.Contains("File", StringComparison.OrdinalIgnoreCase) || n.Contains("Dll", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(requestMembers, n => n.Contains("DryRun", StringComparison.OrdinalIgnoreCase) || n.Contains("OptIn", StringComparison.OrdinalIgnoreCase)
            || n.Contains("Real", StringComparison.OrdinalIgnoreCase) || n.Contains("Force", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Safe_fix_intent_accepts_only_bounded_preference_identifiers()
    {
        var token = Revifox.Core.StartupTargetToken.For(Revifox.Core.RunScope.CurrentUser, "KnownStartup");
        var request = new PlanSafeFixesBody
        {
            BatchId = "safe-plan", ActionableMetrics = [WireMetricKind.Boot],
            Intent = new SafeFixIntent { ProtectedStartupTokens = [token], DismissedKeys = ["BOOT.STARTUP:" + token] },
        };
        Assert.Null(RequestValidator.ValidatePlanSafeFixes(request));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidatePlanSafeFixes(request with
        {
            Intent = new SafeFixIntent { DismissedKeys = ["BOOT.STARTUP:../startup"] },
        }));
    }

    [Fact]
    public void Accepted_warnings_must_name_entries_of_the_batch_once()
    {
        ApplyBatchBody Body(params string[] accepted) => new() { BatchId = "b1", EntryIds = ["a-b", "c"], ApprovedEntryIds = [], Parameters = [], AcceptedWarningEntryIds = accepted };
        Assert.Null(RequestValidator.ValidateApply(Body("c")));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(Body("d")));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(Body("c", "c")));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(Body((string)null!)));
    }

    [Fact]
    public void The_closed_enums_have_exactly_the_documented_members()
    {
        Assert.Equal(["Hello", "ApplyBatch", "UndoChange", "GetStatus", "Cancel", "PlanSafeFixes", "PlanBatch", "PlanRevertAll", "RevertAll", "KeepCurrent", "PlanUndoRun", "UndoRun", "RefreshCatalog"], Enum.GetNames<RequestKind>());   // body order in the validator relies on this
        Assert.Equal(["Challenge", "HelloAck", "ApplyBatch", "UndoChange", "Status", "Cancel", "Error", "PlanSafeFixes", "PlanBatch", "PlanRevertAll", "RevertAll", "KeepCurrent", "PlanUndoRun", "UndoRun", "RefreshCatalog"], Enum.GetNames<ReplyKind>());
        Assert.Equal(["Safe", "NeedsOk"], Enum.GetNames<WireTier>());
        Assert.Equal(["Reversible", "PartlyReversible", "NotReversible"], Enum.GetNames<WireReversibility>());
        Assert.Equal(["Responsiveness", "Boot", "MemoryPressure", "Storage", "Stability", "BackgroundLoad"], Enum.GetNames<WireMetricKind>());
    }

    [Fact]
    public void A_run_declaration_covers_its_batch_and_run_requests_are_shape_checked()
    {
        var token = Revifox.Core.StartupTargetToken.For(Revifox.Core.RunScope.CurrentUser, "Known");
        var batch = new ApplyBatchBody { BatchId = "b", EntryIds = ["a"], ApprovedEntryIds = ["a"], Parameters = [] };
        ApplyBatchBody With(RunDeclaration run) => batch with { Run = run };
        Assert.Null(RequestValidator.ValidateApply(With(new() { Items = [new RunItem { EntryId = "a" }, new RunItem { EntryId = "s", Token = token }] })));
        Assert.Null(RequestValidator.ValidateApply(With(new() { RunId = "run-1" })));
        foreach (var bad in new RunDeclaration[]
        {
            new(), new() { RunId = "run-1", Items = [new RunItem { EntryId = "a" }] }, new() { Items = [] }, new() { RunId = "../x" },
            new() { Items = [new RunItem { EntryId = "other" }] },                                        // the batch is not among them
            new() { Items = [new RunItem { EntryId = "a" }, new RunItem { EntryId = "a" }] },
            new() { Items = [new RunItem { EntryId = "a" }, new RunItem { EntryId = "s", Token = "x" }] },
            new() { Items = Enumerable.Range(0, IpcLimits.MaxRunItems + 1).Select(i => new RunItem { EntryId = "a" + i }).ToList() },
        })
            Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(With(bad)));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(new IpcRequest { Kind = RequestKind.PlanBatch, Seq = 1, Nonce = Nonce, PlanBatch = With(new() { RunId = "run-1" }) }));

        var body = new UndoRunBody { RunId = "run-1", RequestId = "r" };
        var digest = new string('a', 64);
        Assert.Null(RequestValidator.ValidateUndoRun(body, preview: true));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateUndoRun(body, preview: false));
        Assert.Null(RequestValidator.ValidateUndoRun(body with { PlanDigest = digest }, preview: false));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateUndoRun(body with { PlanDigest = digest }, preview: true));
    }

    [Fact]
    public void A_full_recovery_reply_fits_the_frame_limit()
    {
        var text = new string('ی', 300);   // the engine clips both texts to 300 characters; non-ASCII is the longest on the wire
        var item = new RevertAllItem { ChangeId = new string('a', 64) + ":999999999", EntryId = new string('a', 64), Verdict = WireUndoVerdict.Conflict, WorldChanged = false, State = WireChangeState.Conflict, Explanation = text, Recommendation = text };
        var reply = new IpcReply
        {
            Kind = ReplyKind.UndoRun, Seq = 1,
            UndoRun = new RevertAllReply { RequestId = "r", DryRun = false, AllClean = false, RestoredCount = 0, AlreadyCleanCount = 0, SkippedOrUnchangedCount = 200, FailedCount = 0,
                Items = Enumerable.Repeat(item, IpcLimits.MaxStatusChanges).ToList(), RemainingCount = 0, PlanDigest = new string('a', 64) },
        };
        Assert.True(IpcJson.Serialize(reply).Length <= IpcLimits.MaxReplyBytes);
    }

    [Fact]
    public async Task A_client_names_an_engine_of_another_version()
    {
        var (server, client) = MemoryEnd.Pair();
        var challenge = new IpcReply { Kind = ReplyKind.Challenge, Seq = 0, Challenge = new ChallengeBody { ProtocolVersion = 1, Nonce = Nonce, MaxRequestBytes = IpcLimits.MaxRequestBytes } };
        await Revifox.Ipc.Framing.FrameCodec.WriteAsync(server, IpcJson.Serialize(challenge), IpcLimits.MaxReplyBytes, TestContext.Current.CancellationToken);
        var refused = await Assert.ThrowsAsync<Revifox.Ipc.Client.IpcClientException>(() => Revifox.Ipc.Client.IpcClientSession.ConnectAsync(client, TestContext.Current.CancellationToken));
        Assert.True(refused.OtherVersion);
    }

    [Fact]
    public void PlanBatch_uses_the_apply_body_and_the_same_validation()
    {
        var ok = new ApplyBatchBody { BatchId = "b", EntryIds = ["a"], ApprovedEntryIds = ["a"], Parameters = [] };
        var plan = new IpcRequest { Kind = RequestKind.PlanBatch, Seq = 1, Nonce = Nonce, PlanBatch = ok };
        Assert.True(IpcJson.TryParseRequest(IpcJson.Serialize(plan), out var back));
        Assert.Equal(["a"], back!.PlanBatch!.EntryIds);
        Assert.Null(RequestValidator.Validate(back));
        Assert.Contains("\"planBatch\"", Encoding.UTF8.GetString(IpcJson.Serialize(plan)));

        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(plan with { PlanBatch = null }));                                       // body missing
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(plan with { PlanBatch = null, ApplyBatch = ok }));                     // apply body under PlanBatch
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(plan with { ApplyBatch = ok }));                                       // two bodies
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(Apply(ok) with { ApplyBatch = null, PlanBatch = ok }));               // plan body under ApplyBatch
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(plan with { PlanBatch = ok with { EntryIds = ["a", "a"] } }));
        Assert.Equal(ErrorCode.InvalidParameter, RequestValidator.Validate(plan with
        {
            PlanBatch = ok with { Parameters = [new ParameterValue { EntryId = "other", OpIndex = 0, Value = 1 }] },
        }));
    }

    [Theory]
    [InlineData("applyBatch", "ApplyBatch", "\"dryRun\":false")]
    [InlineData("applyBatch", "ApplyBatch", "\"explicitOptIn\":true")]
    [InlineData("applyBatch", "ApplyBatch", "\"live\":true")]
    [InlineData("planBatch", "PlanBatch", "\"dryRun\":false")]
    [InlineData("planBatch", "PlanBatch", "\"explicitOptIn\":true")]
    [InlineData("planBatch", "PlanBatch", "\"applyOptIn\":true")]
    public void No_request_body_can_carry_a_live_or_opt_in_switch(string member, string kind, string smuggled) =>
        Assert.False(Parses(Json("\"" + member + "\":{\"batchId\":\"a\",\"entryIds\":[\"x\"],\"approvedEntryIds\":[],\"parameters\":[]," + smuggled + "}", kind)));

    [Fact]
    public void Entry_results_carry_the_engine_tier_and_reversibility_as_exact_names()
    {
        var reply = new IpcReply
        {
            Kind = ReplyKind.PlanBatch, Seq = 2,
            PlanBatch = new ApplyBatchReply
            {
                BatchId = "b", DryRun = true, ModeReason = "m", PreflightIssues = [], Halted = false,
                Entries = [new EntryResult { EntryId = "a", Disposition = WireDisposition.Planned, Reason = "r", Changes = [], Tier = WireTier.NeedsOk, Reversibility = WireReversibility.PartlyReversible }],
            },
        };
        var json = Encoding.UTF8.GetString(IpcJson.Serialize(reply));
        Assert.Contains("\"tier\":\"NeedsOk\"", json);
        Assert.Contains("\"reversibility\":\"PartlyReversible\"", json);
        Assert.True(IpcJson.TryParseReply(Encoding.UTF8.GetBytes(json), out var back));
        Assert.Equal(WireTier.NeedsOk, back!.PlanBatch!.Entries[0].Tier);
        Assert.Equal(WireReversibility.PartlyReversible, back.PlanBatch.Entries[0].Reversibility);

        // Optional (an engine that could not resolve the id leaves them out), but strict when present.
        Assert.True(IpcJson.TryParseReply(Encoding.UTF8.GetBytes(json.Replace(",\"tier\":\"NeedsOk\"", "")), out _));
        Assert.False(IpcJson.TryParseReply(Encoding.UTF8.GetBytes(json.Replace("\"NeedsOk\"", "\"needsok\"")), out _));
        Assert.False(IpcJson.TryParseReply(Encoding.UTF8.GetBytes(json.Replace("\"NeedsOk\"", "1")), out _));
        Assert.False(IpcJson.TryParseReply(Encoding.UTF8.GetBytes(json.Replace("\"PartlyReversible\"", "\"Maybe\"")), out _));
    }

    [Fact]
    public void PlanSafeFixes_validation_rejects_bad_batch_id_duplicates_and_undefined_metrics()
    {
        var ok = new PlanSafeFixesBody { BatchId = "safe-1", ActionableMetrics = [WireMetricKind.Boot, WireMetricKind.Storage] };
        Assert.Null(RequestValidator.Validate(new IpcRequest { Kind = RequestKind.PlanSafeFixes, Seq = 1, Nonce = Nonce, PlanSafeFixes = ok }));
        Assert.Null(RequestValidator.Validate(new IpcRequest { Kind = RequestKind.PlanSafeFixes, Seq = 1, Nonce = Nonce, PlanSafeFixes = ok with { ActionableMetrics = [] } }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidatePlanSafeFixes(ok with { BatchId = "../bad" }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidatePlanSafeFixes(ok with { ActionableMetrics = [WireMetricKind.Boot, WireMetricKind.Boot] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidatePlanSafeFixes(ok with { ActionableMetrics = [(WireMetricKind)99] }));
    }

    [Theory]
    [InlineData("entry-a", true)]
    [InlineData("a", true)]
    [InlineData("a1-b2-c3", true)]
    [InlineData("", false)]
    [InlineData("Entry-A", false)]
    [InlineData("a--b", false)]
    [InlineData("-a", false)]
    [InlineData("a-", false)]
    [InlineData("a_b", false)]
    [InlineData("a.b", false)]
    [InlineData("a\n", false)]
    [InlineData("a b", false)]
    [InlineData(@"C:\Windows\System32\cmd.exe", false)]
    [InlineData(@"\\server\share", false)]
    [InlineData("../etc", false)]
    [InlineData("a;calc", false)]
    [InlineData("$(calc)", false)]
    [InlineData("%TEMP%", false)]
    [InlineData("http://x", false)]
    [InlineData("\u0430bc", false)]   // Cyrillic a
    public void Entry_ids_must_be_lowercase_slugs(string id, bool ok) => Assert.Equal(ok, RequestValidator.IsEntryId(id));

    [Fact]
    public void Id_length_is_capped_before_matching()
    {
        Assert.True(RequestValidator.IsEntryId(new string('a', 64)));
        Assert.False(RequestValidator.IsEntryId(new string('a', 65)));
        Assert.False(RequestValidator.IsBatchId(new string('a', 65)));
        Assert.False(RequestValidator.IsEntryId(null));
    }

    [Theory]
    [InlineData("b1:0", true)]
    [InlineData("batch-1.x:12", true)]
    [InlineData("b1", false)]
    [InlineData("b1:", false)]
    [InlineData(":1", false)]
    [InlineData("b1:-1", false)]
    [InlineData("b1:1234567890", false)]
    [InlineData("b1:0\n", false)]
    [InlineData("b1:0:0", false)]
    [InlineData("../x:0", false)]
    public void Change_ids_are_batch_colon_index(string id, bool ok) => Assert.Equal(ok, RequestValidator.IsChangeId(id));

    [Fact]
    public void Nonces_are_exactly_32_canonical_base64_bytes()
    {
        Assert.True(RequestValidator.IsNonce(Nonce));
        Assert.False(RequestValidator.IsNonce(null));
        Assert.False(RequestValidator.IsNonce(""));
        Assert.False(RequestValidator.IsNonce(Convert.ToBase64String(new byte[31])));
        Assert.False(RequestValidator.IsNonce(Convert.ToBase64String(new byte[33])));
        Assert.False(RequestValidator.IsNonce(Nonce[..^1] + "!"));
    }

    private static IpcRequest Apply(ApplyBatchBody b) => new() { Kind = RequestKind.ApplyBatch, Seq = 1, Nonce = Nonce, ApplyBatch = b };

    private const string GoodToken = "hkcu.foo-updater.0123456789ab";

    [Fact]
    public void A_chosen_game_path_round_trips_and_is_bounded_unique_and_tied_to_a_listed_entry()
    {
        const string game = @"C:\Games\Lab\game.exe";
        var ok = new ApplyBatchBody
        {
            BatchId = "b", EntryIds = ["a"], ApprovedEntryIds = ["a"], Parameters = [],
            GpuTargets = [new GpuTarget { EntryId = "a", Path = game }],
            Run = new RunDeclaration { Items = [new RunItem { EntryId = "a", Path = game }] },
        };
        Assert.True(IpcJson.TryParseRequest(IpcJson.Serialize(Apply(ok)), out var back));
        Assert.Equal(game, back!.ApplyBatch!.GpuTargets![0].Path);
        Assert.Null(RequestValidator.Validate(back));
        Assert.Equal(6, IpcLimits.ProtocolVersion);

        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { GpuTargets = [new GpuTarget { EntryId = "other", Path = game }] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { GpuTargets = [new GpuTarget { EntryId = "a", Path = @"\\server\share\g.exe" }] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { GpuTargets = [new GpuTarget { EntryId = "a", Path = game }, new GpuTarget { EntryId = "a", Path = game }] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { GpuTargets = [.. Enumerable.Range(0, IpcLimits.MaxGpuTargetsPerBatch + 1).Select(_ => new GpuTarget { EntryId = "a", Path = game })] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { StartupTargets = [new StartupTarget { EntryId = "a", Token = GoodToken }] }));
        // A run item names a token or a path, never both.
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { Run = new RunDeclaration { Items = [new RunItem { EntryId = "a", Token = GoodToken, Path = game }] } }));
    }

    [Fact]
    public void A_startup_token_round_trips_and_is_checked_for_shape_length_and_binding()
    {
        var ok = new ApplyBatchBody
        {
            BatchId = "b", EntryIds = ["a"], ApprovedEntryIds = ["a"], Parameters = [],
            StartupTargets = [new StartupTarget { EntryId = "a", Token = GoodToken }],
        };
        Assert.True(IpcJson.TryParseRequest(IpcJson.Serialize(Apply(ok)), out var back));
        Assert.Equal(GoodToken, back!.ApplyBatch!.StartupTargets![0].Token);
        Assert.Null(RequestValidator.Validate(back));
        Assert.Null(RequestValidator.ValidateApply(ok with { StartupTargets = null }));
        Assert.Null(RequestValidator.ValidateApply(ok with { StartupTargets = [] }));

        string[] badTokens =
        [
            "", "HKCU.FOO.0123456789AB", "hkcu.foo.0123456789a", "hkcu.foo.0123456789abc", "hkcu..0123456789ab", "hkey.foo.0123456789ab", "hkcu.foo.bar.0123456789ab",
            "C:\\Windows\\evil.exe", "hkcu.foo.0123456789ab\n", "hkcu.foo/..\\x.0123456789ab", "hkcu." + new string('a', 61) + ".0123456789ab", "hkcu." + new string('a', 200) + ".0123456789ab", null!,
        ];
        foreach (var bad in badTokens)
            Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { StartupTargets = [new StartupTarget { EntryId = "a", Token = bad }] }));

        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { StartupTargets = [new StartupTarget { EntryId = "zzz", Token = GoodToken }] }));            // entry not in the batch
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { StartupTargets = [new StartupTarget { EntryId = "bad id", Token = GoodToken }] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { StartupTargets = [null!] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with
        {
            StartupTargets = [new StartupTarget { EntryId = "a", Token = GoodToken }, new StartupTarget { EntryId = "a", Token = "hklm.foo.0123456789ab" }],               // bound twice
        }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with
        {
            StartupTargets = Enumerable.Range(0, IpcLimits.MaxStartupTargetsPerBatch + 1).Select(i => new StartupTarget { EntryId = "a", Token = GoodToken }).ToList(),
        }));
    }

    [Theory]
    [InlineData("\"startupTargets\":[{\"entryId\":\"x\",\"token\":\"" + GoodToken + "\",\"name\":\"Foo\"}]")]            // a name smuggled next to the token
    [InlineData("\"startupTargets\":[{\"entryId\":\"x\",\"token\":\"" + GoodToken + "\",\"command\":\"cmd /c calc\"}]")]
    [InlineData("\"startupTargets\":[{\"entryId\":\"x\"}]")]                                                              // token missing
    [InlineData("\"startupTargets\":[{\"entryId\":\"x\",\"token\":null}]")]
    [InlineData("\"startupTargets\":[{\"entryId\":\"x\",\"token\":\"" + GoodToken + "\",\"token\":\"" + GoodToken + "\"}]")]   // duplicate key
    [InlineData("\"startupTargets\":{\"entryId\":\"x\",\"token\":\"" + GoodToken + "\"}")]                              // not an array
    public void A_startup_target_with_extra_missing_null_or_duplicate_members_does_not_parse(string targets) =>
        Assert.False(Parses(Json("\"applyBatch\":{\"batchId\":\"a\",\"entryIds\":[\"x\"],\"approvedEntryIds\":[],\"parameters\":[]," + targets + "}", "ApplyBatch")));

    [Fact]
    public void The_validator_enforces_body_presence_and_apply_shape()
    {
        var ok = new ApplyBatchBody { BatchId = "b", EntryIds = ["a"], ApprovedEntryIds = ["a"], Parameters = [new ParameterValue { EntryId = "a", OpIndex = 0, Value = 1 }] };
        Assert.Null(RequestValidator.Validate(Apply(ok)));

        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(Apply(ok) with { ApplyBatch = null }));                                       // body missing
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(Apply(ok) with { Cancel = new CancelBody { BatchId = "b" } }));               // two bodies
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(Apply(ok) with { Kind = RequestKind.Cancel }));                               // wrong body for the kind
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(Apply(ok) with { Seq = 0 }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(Apply(ok) with { Nonce = "x" }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(Apply(ok) with { Kind = (RequestKind)99 }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(null));

        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { EntryIds = [] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { EntryIds = Enumerable.Range(0, 33).Select(i => "e" + i).ToList() }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { EntryIds = ["a", "a"] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { EntryIds = ["a", null!] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { ApprovedEntryIds = ["zzz"] }));                                // not in the batch
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { ApprovedEntryIds = ["a", "a"] }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateApply(ok with { BatchId = "bad id" }));
        Assert.Equal(ErrorCode.InvalidParameter, RequestValidator.ValidateApply(ok with { Parameters = [new ParameterValue { EntryId = "other", OpIndex = 0, Value = 1 }] }));
        Assert.Equal(ErrorCode.InvalidParameter, RequestValidator.ValidateApply(ok with { Parameters = [new ParameterValue { EntryId = "a", OpIndex = -1, Value = 1 }] }));
        Assert.Equal(ErrorCode.InvalidParameter, RequestValidator.ValidateApply(ok with { Parameters = [new ParameterValue { EntryId = "a", OpIndex = 64, Value = 1 }] }));
        Assert.Equal(ErrorCode.InvalidParameter, RequestValidator.ValidateApply(ok with
        {
            Parameters = [new ParameterValue { EntryId = "a", OpIndex = 0, Value = 1 }, new ParameterValue { EntryId = "a", OpIndex = 0, Value = 2 }],
        }));
        Assert.Equal(ErrorCode.InvalidParameter, RequestValidator.ValidateApply(ok with { Parameters = [null!] }));
    }

    [Fact]
    public void Hello_needs_the_exact_protocol_version()
    {
        var hello = new IpcRequest { Kind = RequestKind.Hello, Seq = 1, Nonce = Nonce, Hello = new HelloBody { ProtocolVersion = IpcLimits.ProtocolVersion } };
        Assert.Null(RequestValidator.Validate(hello));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.Validate(hello with { Hello = new HelloBody { ProtocolVersion = IpcLimits.ProtocolVersion - 1 } }));
    }
}
