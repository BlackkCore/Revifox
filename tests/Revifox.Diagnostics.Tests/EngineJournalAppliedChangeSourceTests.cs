using Revifox.Core;

namespace Revifox.Diagnostics;

public class EngineJournalAppliedChangeSourceTests
{
    [Fact]
    public void Live_source_reports_no_changes_until_real_applies_exist()
    {
        var changes = new EngineJournalAppliedChangeSource().Read();
        Assert.Empty(changes);
        Assert.Empty(ChangeMeasurement.Measure(changes, [], []));
    }
}
