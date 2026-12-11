using Revifox.Core;

namespace Revifox.Diagnostics;

public class EngineJournalAppliedChangeSourceTests
{
    [Fact]
    public void Live_source_reports_no_changes_until_real_applies_exist()
    {
        var isolatedPath = Path.Combine(Path.GetTempPath(), $"revifox-no-applies-{Guid.NewGuid():N}", "applied-changes.json");
        var changes = new EngineJournalAppliedChangeSource(isolatedPath).Read();
        Assert.Empty(changes);
        Assert.Empty(ChangeMeasurement.Measure(changes, [], []));
    }
}
