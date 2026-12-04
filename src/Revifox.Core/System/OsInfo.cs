namespace Revifox.Core;

public sealed record OsInfo(int Build, int Ubr, string DisplayVersion, string Edition, string Architecture, long UptimeSeconds, bool FastStartupSwitch, bool HibernateEnabled)
{
    /// <summary>Fast Startup only takes effect when both the switch and hibernation are on (gate finding G1).</summary>
    public bool FastStartupEffective => FastStartupSwitch && HibernateEnabled;

    /// <summary>"11-24H2" style feature version; empty when the build or display version is not a known shape (an unknown version fails closed everywhere it is used).</summary>
    public string FeatureVersion => Build > 0 && System.Text.RegularExpressions.Regex.IsMatch(DisplayVersion ?? "", @"^[0-9]{2}H[12]\z", System.Text.RegularExpressions.RegexOptions.CultureInvariant)
        ? $"{(Build >= 22000 ? "11" : "10")}-{DisplayVersion}" : "";
}
