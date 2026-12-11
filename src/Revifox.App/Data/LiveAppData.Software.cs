using Revifox.Core;
using Revifox.Core.Apps;
using Revifox.Windows;

namespace Revifox.App.Data;

public sealed partial class LiveAppData
{
    /// <summary>
    /// Read-only installed software inventory and package attribution.
    /// Joins existing <see cref="ExpandedInventoryReader"/> (Win32 ARP/MSI apps, services, scheduled tasks),
    /// <see cref="StartupReader"/> entries, and cached read-only WinGet mappings via <see cref="SoftwareAttributionAnalyzer"/>.
    /// Strictly read-only: never removes, modifies, or preselects any application.
    /// </summary>
    public SoftwareInventoryAttributionReport LoadSoftwareAttribution()
    {
        var expanded = ExpandedInventoryReader.Read(
            _registry,
            processSource: _processCounters,
            clock: _clock);

        IReadOnlyList<StartupItem> startupItems;
        try
        {
            startupItems = ReadStartupItems().Items;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            startupItems = [];
        }

        var winGet = LoadWinGet();
        var winGetDescriptors = winGet.Status == WinGetStatus.Ok
            ? winGet.Apps.Select(a => new WinGetPackageDescriptor(a.Id, a.Name, a.Version, a.AvailableVersion)).ToList()
            : [];

        var store = StoreAppReader.Read(_registry);
        return SoftwareAttributionAnalyzer.Analyze(
            inventory: expanded,
            startupItems: startupItems,
            appXPackages: store.Packages,
            winGetPackages: winGetDescriptors)
            with { StoreAppsStatus = store.RegisteredStatus, ProvisionedStatus = store.ProvisionedStatus };
    }

    /// <summary>
    /// Intelligent Debloat advisory combining attribution with reversible-first impact ordering.
    /// Never preselects any removal or classifies unobserved apps as unnecessary.
    /// </summary>
    public IntelligentDebloatReport LoadDebloatAdvisory(
        IReadOnlyDictionary<string, DebloatEvidenceContext>? evidenceByPackageId = null,
        ISet<string>? userExcludedPackageIds = null) =>
        IntelligentDebloatAdvisor.Evaluate(LoadSoftwareAttribution(), evidenceByPackageId, userExcludedPackageIds);
}
