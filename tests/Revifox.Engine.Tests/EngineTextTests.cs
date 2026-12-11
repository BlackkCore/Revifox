using Revifox.Core;

namespace Revifox.Engine.Tests;

public sealed class EngineTextTests
{
    [Fact]
    public void Every_template_reads_back_its_own_key_and_values()
    {
        foreach (var (key, template) in EngineText.Templates)
        {
            var args = Enumerable.Range(0, 4).Select(i => (object)$"v{i}.x:{i}").ToArray();
            var part = Assert.Single(EngineText.Parse(string.Format(template, args))!);
            if (key is "KeepOnlyConflictReply") Assert.StartsWith("KeepOnlyConflict", part.Key);
            else Assert.Equal(key, part.Key);
            for (var i = 0; i < part.Args.Count; i++) Assert.Equal((string)args[i], part.Args[i]);
        }
    }

    [Fact]
    public void Appended_sentences_and_nested_outcomes_are_read_back()
    {
        var restored = EngineText.Parse("restored the original dword:1. Undo recommended: a print queue uses it.")!;
        Assert.Equal(["Restored", "UndoRecommended"], restored.Select(p => p.Key));
        Assert.Equal("dword:1", restored[0].Args[0]);
        var preview = Assert.Single(EngineText.Parse("dry-run: would set setting 'visual-effects.transparency' to dword:0")!);
        Assert.Equal("SetSetting", Assert.Single(EngineText.Parse(preview.Args[0])!).Key);
        Assert.Null(EngineText.Parse("Access to the path is denied."));
    }

    /// <summary>Drift guard: what the runner, undo and keep-current really write must still read back.</summary>
    [Fact]
    public void Notes_written_by_apply_undo_and_conflict_flows_are_all_known()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var world = new FakeSystemAdapter().SeedService("foo-svc", Revifox.Catalog.ServiceStartType.Automatic).SeedRegistry("visual-effects.transparency", 1);
        var runner = new ChangeRunner(journal, world);
        var op = new Revifox.Catalog.SetRegistryValue { Setting = new("visual-effects.transparency"), Value = 0 };
        var first = Assert.Single(runner.Run("b1", [Ops.Spec(op, "entry-a")]).Changes);
        var undo = new UndoService(journal, world);
        var notes = new List<string> { undo.Undo(first.ChangeId, UndoOptions.Live with { DryRun = true }).Explanation, undo.Undo(first.ChangeId, UndoOptions.Live).Explanation };
        runner.Run("b2", [Ops.Spec(op, "entry-a")]);
        world.SeedRegistry("visual-effects.transparency", 1);
        runner.Run("b3", [Ops.Spec(new Revifox.Catalog.SetRegistryValue { Setting = new("visual-effects.transparency"), Value = 1 }, "entry-a")]);
        notes.Add(undo.Undo("b2:0", UndoOptions.Live).Explanation);
        notes.Add(undo.KeepCurrent("b2:0").Explanation);

        notes.AddRange(journal.Changes().SelectMany(row => journal.History(row.ChangeId)).Select(row => row.Note));
        foreach (var note in notes.Where(n => n.Length > 0)) Assert.True(EngineText.Parse(note) is not null, "unknown engine wording: " + note);
    }

    [Fact]
    public void Every_operation_description_is_known() => Assert.NotNull(EngineText.Parse(
        Executor.Describe(Revifox.Catalog.OperationKind.SetRegistryValue, new Revifox.Catalog.SetRegistryValue { Setting = new("visual-effects.transparency"), Value = 0 })));
}
