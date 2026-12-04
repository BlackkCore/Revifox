using Revifox.Core;

namespace Revifox.Windows;

public sealed record EventQueryResult(SourceStatus Status, IReadOnlyList<EventRecordData> Events);
