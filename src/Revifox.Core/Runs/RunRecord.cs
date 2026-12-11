namespace Revifox.Core;

public sealed record RunRecord(DateTimeOffset RunAtUtc, SourceStatus BootPerfStatus, int BootsRead, int BootsStored);
