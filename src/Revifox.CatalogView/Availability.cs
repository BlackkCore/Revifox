using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.CatalogView;

/// <summary>The facts about this PC the availability label needs. Plain strings: the app cannot name catalog types.</summary>
public sealed record PcFacts(string FeatureVersion, string EditionId, string Architecture, ManagedPcState? Managed)
{
    /// <param name="managed">What the managed-PC reader concluded; null when it could not be read (counts as possibly managed, never as unmanaged).</param>
    public static PcFacts From(OsInfo os, ManagedPcState? managed) => new(os.FeatureVersion, os.Edition, os.Architecture, managed);

    /// <summary>OS facts could not be read: every fix then reads as preview-only (fail closed).</summary>
    public static PcFacts Unknown { get; } = new("", "", "", null);
}

/// <summary>
/// Whether the engine could make this fix on this PC, as far as the app can tell without asking it: open after accepting a warning
/// (<see cref="ValidationGate.OpenByAcceptance"/>), or validated for this version and edition, inside the tested range and still serviced. A label only. The engine decides again at preview and at apply time (managed PC, policy,
/// signed catalog, explicit opt-in), and a label of "available" never makes the app change anything.
/// </summary>
public sealed record EntryAvailability(AvailabilityKind Kind)
{
    public bool Available => Kind == AvailabilityKind.Available;

    /// <summary>Available, or available once the user accepts the warning.</summary>
    public bool CanApply => Kind is AvailabilityKind.Available or AvailabilityKind.AvailableUntested or AvailabilityKind.AvailableOutOfSupport or AvailabilityKind.AvailableUntestedOutOfSupport;
}

public enum AvailabilityKind { Available, NotTestedHere, OutsideTestedRange, VersionNotServiced, ManagedPc, Unknown, AvailableUntested, AvailableOutOfSupport, AvailableUntestedOutOfSupport, HardwareNotVerified }

public static class EntryAvailabilityRules
{
    public static EntryAvailability Evaluate(CatalogEntry entry, PcFacts pc, DateTimeOffset now)
    {
        // The shipped engine runs in its default managed mode (diagnosis-only): anything but a positively unmanaged PC is refused there, so it is refused here.
        if (pc.Managed != ManagedPcState.Unmanaged) return new(AvailabilityKind.ManagedPc);
        if (ValidationGate.HardwareProblem(entry) is not null) return new(AvailabilityKind.HardwareNotVerified);
        var edition = ValidationGate.EditionOf(pc.EditionId);
        if (ValidationGate.OpenByAcceptance(entry, pc.FeatureVersion, edition, ValidationGate.ArchitectureOf(pc.Architecture), ValidationGate.IsOtherClientEdition(pc.EditionId)))
        {
            var warning = ValidationGate.WarningFor(entry, pc.FeatureVersion, edition, now);
            return new(warning switch
            {
                { Untested: true, OutOfSupport: true } => AvailabilityKind.AvailableUntestedOutOfSupport,
                { Untested: true } => AvailabilityKind.AvailableUntested,
                { OutOfSupport: true } => AvailabilityKind.AvailableOutOfSupport,
                _ => AvailabilityKind.Available,
            });
        }
        var status = ValidationGate.StatusFor(entry, pc.FeatureVersion, edition);
        if (status < ValidationGate.MinimumStatus)
            return new(AvailabilityKind.NotTestedHere);
        if (ValidationGate.CompatibilityProblem(entry, pc.FeatureVersion, edition, ValidationGate.ArchitectureOf(pc.Architecture)) is not null)
            return new(AvailabilityKind.OutsideTestedRange);
        if (ValidationGate.ServicingProblem(pc.FeatureVersion, edition, now) is not null)
            return new(AvailabilityKind.VersionNotServiced);
        return new(AvailabilityKind.Available);
    }
}
