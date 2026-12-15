namespace Revifox.Core.Tests;

public class ServicingRelevanceTests
{
    [Theory]
    [InlineData("Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5099999)", true)]
    [InlineData("Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.1.1.0) - Current Channel (Broad)", false)]
    [InlineData("Definition Update for Windows Defender Antivirus - KB2267602 (Definition 1.1.1.0)", false)]
    [InlineData("Update for Microsoft Defender Antivirus antimalware platform - KB4052623 (Version 4.18.1.0)", false)]
    [InlineData("Update for Windows Security platform - KB5007651 (Version 10.0.29510.1001)", false)]
    [InlineData("9ABCDEFGHJKL-Vendor.SomeStoreApp", false)]
    [InlineData("Microsoft Corporation AudioProcessingObject Driver Update (1.0.4.7057)", true)]
    [InlineData("Windows Malicious Software Removal Tool x64 - v5.130 (KB890830)", true)]
    [InlineData("9abcdefghjkl-lowercase-id is not a store id", true)]
    [InlineData("Short", true)]
    public void IsRelevant_FiltersDefinitionAndStoreUpdates(string title, bool relevant) =>
        Assert.Equal(relevant, ServicingRelevance.IsRelevant(new TimelineEvent(DateTimeOffset.UnixEpoch, TimelineEventKind.WindowsUpdateInstalled, title, null)));
}
