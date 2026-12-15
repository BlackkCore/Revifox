namespace Revifox.Windows;

public sealed record EventRecordData(int Id, string Provider, DateTimeOffset TimeCreatedUtc, IReadOnlyList<string?> Values);
