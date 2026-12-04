using Revifox.App.Resources;
using Revifox.Ipc.Contracts;

namespace Revifox.App.Engine;

/// <summary>The stand-in engine for the fixture launch: the same fake fixes the fixture review screen offers, plus a small journal so the Changes screen has something to show.</summary>
public static class FixtureEngine
{
    public static SimulatedEngineClient Create(bool withHistory)
    {
        SimulatedFix[] fixes =
        [
            new("fixture-startup-helper", Strings.Get("SimChangeStartup"), Strings.Get("SimStateOn"), Strings.Get("SimStateOff")),
            new(Data.FixtureAppData.FixtureStartupTemplate, Strings.Get("SimChangeStartupItem"), Strings.Get("SimStateOn"), Strings.Get("SimStateOff")),
            new("fixture-remove-old-tool", Strings.Get("SimChangeRemove"), Strings.Get("SimStateInstalled"), Strings.Get("SimStateRemoved")),
            new("fixture-delete-leftovers", Strings.Get("SimChangeDelete"), null, Strings.Get("SimStateDeleted")),
        ];
        ChangeRecord[] history = withHistory
            ?
            [
                new("batch-1:0", "fixture-startup-helper", WireChangeState.Verified, Strings.Get("SimNoteVerified")),
                new("batch-1:1", "fixture-remove-old-tool", WireChangeState.Applied, Strings.Get("SimNoteChanged")),
            ]
            : [];
        var undo = new Dictionary<string, UndoOutcome>
        {
            ["batch-1:0"] = new("batch-1:0", WireUndoVerdict.Restore, true, false, WireChangeState.Reverted, Strings.Get("SimUndoRestored"), null),
            ["batch-1:1"] = new("batch-1:1", WireUndoVerdict.Conflict, true, false, WireChangeState.Conflict, Strings.Get("SimUndoConflict"), null),
        };
        return new SimulatedEngineClient(fixes, history, undo);
    }
}
