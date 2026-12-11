using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

/// <summary>Threat T6: a journal that fails its integrity check is detected on open and Recovery refuses to act on it.</summary>
public class TamperTests
{
    /// <summary>Two changes taken to Verified (10 events), then the file is closed so it can be edited like an attacker would.</summary>
    private static TempDataDirectory Build()
    {
        var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        StateMachineTests.Reach(j, ChangeState.Verified, Ops.Svc("svc-a"), "b1", 0);
        StateMachineTests.Reach(j, ChangeState.Verified, Ops.Svc("svc-b"), "b1", 1);
        return dir;
    }

    private static void AssertRefused(TempDataDirectory dir, string reasonPart)
    {
        using var j = ChangeJournal.Open(dir);
        Assert.False(j.Integrity.Ok);
        Assert.Contains(reasonPart, j.Integrity.Reason, StringComparison.OrdinalIgnoreCase);
        var world = new FakeSystemAdapter().SeedService("svc-a", ServiceStartType.Disabled);
        var ex = Assert.Throws<JournalTamperedException>(() => Recovery.Run(j, world));
        Assert.Contains(reasonPart, ex.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(world.Calls); // refused BEFORE reading or touching anything
        Assert.Throws<JournalTamperedException>(() => j.Plan("b9", 0, "entry-a", 0, Ops.Svc("svc-z"), Reversibility.Reversible));
        Assert.Throws<JournalTamperedException>(() => j.Changes());
        Assert.Throws<JournalTamperedException>(() => j.Transition("b1:0", ChangeState.Conflict));
    }

    [Fact]
    public void An_untouched_journal_passes()
    {
        using var dir = Build();
        using var j = ChangeJournal.Open(dir);
        Assert.True(j.Integrity.Ok);
        Assert.Equal(10, j.HeadSeq);
    }

    [Theory]
    [InlineData("operation", "UPDATE events SET operation=replace(operation,'svc-a','svc-x') WHERE seq=1", "stored value was changed")]
    [InlineData("target_snapshot", "UPDATE events SET target_snapshot=replace(target_snapshot,'Disabled','Automatic') WHERE seq=6", "stored value was changed")]
    [InlineData("batch_id", "UPDATE events SET batch_id='b7' WHERE seq=10", "stored value was changed")]
    [InlineData("created_utc", "UPDATE events SET created_utc='2000-01-01T00:00:00.0000000Z' WHERE seq=3", "stored value was changed")]
    [InlineData("reversibility", "UPDATE events SET reversibility='NotReversible' WHERE seq=2", "stored value was changed")]
    [InlineData("original_snapshot", "UPDATE events SET original_snapshot=replace(original_snapshot,'Automatic','Disabled') WHERE seq=4", "stored value was changed")]
    [InlineData("fingerprint", "UPDATE events SET fingerprint='image:evil' WHERE seq=5", "stored value was changed")]
    [InlineData("state (the column that matters)", "UPDATE events SET state='Verified' WHERE seq=3", "stored value was changed")]
    [InlineData("a one-byte flip in the last event", "UPDATE events SET note=note||'x' WHERE seq=10", "stored value was changed")]
    public void A_changed_value_in_any_column_is_detected(string _, string sql, string reason)
    {
        using var dir = Build();
        Raw.Exec(dir.JournalPath, sql);
        AssertRefused(dir, reason);
    }

    [Fact]
    public void A_deleted_middle_row_is_detected()
    {
        using var dir = Build();
        Raw.Exec(dir.JournalPath, "DELETE FROM events WHERE seq=4");
        AssertRefused(dir, "not contiguous");
    }

    [Fact]
    public void Reordered_rows_are_detected()
    {
        using var dir = Build();
        Raw.Exec(dir.JournalPath, "UPDATE events SET seq=100 WHERE seq=2; UPDATE events SET seq=2 WHERE seq=3; UPDATE events SET seq=3 WHERE seq=100;");
        AssertRefused(dir, "");
    }

    [Fact]
    public void Rows_whose_payload_was_swapped_in_place_are_detected()
    {
        using var dir = Build();
        Raw.Exec(dir.JournalPath, """
            CREATE TEMP TABLE t AS SELECT * FROM events WHERE seq IN (2,10);
            UPDATE events SET state=(SELECT state FROM t WHERE seq=10), updated_utc=(SELECT updated_utc FROM t WHERE seq=10) WHERE seq=2;
            """);
        AssertRefused(dir, "");
    }

    [Fact]
    public void A_truncated_tail_is_detected_through_the_head()
    {
        using var dir = Build();
        Raw.Exec(dir.JournalPath, "DELETE FROM events WHERE seq=10");
        AssertRefused(dir, "head");
    }

    [Fact]
    public void An_edited_head_is_detected()
    {
        using var dir = Build();
        Raw.Exec(dir.JournalPath, "UPDATE meta SET value='9' WHERE key='head_seq'");
        AssertRefused(dir, "head");
    }

    [Fact]
    public void A_forged_appended_event_is_detected()
    {
        using var dir = Build();
        Raw.Exec(dir.JournalPath, "INSERT INTO events SELECT 11,batch_id,change_id,entry_id,op_index,operation,'Conflict',original_snapshot,target_snapshot,NULL,fingerprint,reversibility,'forged',created_utc,updated_utc,'AA','BB' FROM events WHERE seq=10");
        AssertRefused(dir, "");
    }

    [Fact]
    public void A_missing_head_row_is_refused()
    {
        using var dir = Build();
        Raw.Exec(dir.JournalPath, "DELETE FROM meta WHERE key='head_hash'");
        AssertRefused(dir, "unreadable");
    }

    [Fact]
    public void A_file_that_is_not_a_database_is_refused_on_open()
    {
        using var dir = new TempDataDirectory();
        File.WriteAllBytes(dir.JournalPath, Enumerable.Range(0, 4096).Select(i => (byte)(i * 31 + 7)).ToArray());
        var ex = Assert.Throws<JournalTamperedException>(() => ChangeJournal.Open(dir));
        Assert.Contains("unreadable", ex.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Tampering_while_the_journal_is_open_is_caught_by_the_next_write_and_by_recovery()
    {
        using var dir = Build();
        using var j = ChangeJournal.Open(dir);
        Assert.True(j.Integrity.Ok);
        Raw.Exec(dir.JournalPath, "UPDATE meta SET value='3' WHERE key='head_seq'");
        Assert.Throws<JournalTamperedException>(() => j.Plan("b9", 0, "entry-a", 0, Ops.Svc("svc-z"), Reversibility.Reversible));
        Assert.False(j.Integrity.Ok);
        Assert.Throws<JournalTamperedException>(() => Recovery.Run(j, new FakeSystemAdapter()));
    }

    [Fact]
    public void Recovery_refuses_a_journal_edited_after_open_even_when_the_head_still_matches()
    {
        using var dir = Build();
        using var j = ChangeJournal.Open(dir);
        Raw.Exec(dir.JournalPath, "UPDATE events SET operation=replace(operation,'svc-a','svc-x') WHERE seq=2");
        var world = new FakeSystemAdapter();
        Assert.Throws<JournalTamperedException>(() => Recovery.Run(j, world));
        Assert.Empty(world.Calls);
    }

    [Fact]
    public void A_non_catalog_operation_smuggled_into_the_journal_cannot_even_be_parsed()
    {
        Assert.Throws<FormatException>(() => OperationCodec.Decode("RunCommand|cmd.exe"));
        Assert.Throws<FormatException>(() => OperationCodec.Decode("SetServiceStartType|C:\\Windows\\evil.exe|Disabled"));
    }
}
