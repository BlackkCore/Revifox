namespace Revifox.App.Design;

/// <summary>How completely a change can be taken back. Presentation-layer mirror of the catalog's reversibility class: the app never references the catalog or engine assemblies.</summary>
public enum ReversibilityClass { Reversible, PartlyReversible, NotReversible }

/// <summary>Whether a change is low-risk (Safe) or needs the user's explicit OK.</summary>
public enum ActionTier { Safe, NeedsOk }

/// <summary>How one of the six score parts reads in words: by its own 0-100 score, or "not measured" when it has none.</summary>
public enum PartStatus { Good, Fair, NeedsLook, NotMeasured }
