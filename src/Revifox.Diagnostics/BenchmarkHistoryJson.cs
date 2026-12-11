using System.Text.Json.Serialization;
using Revifox.Core;

namespace Revifox.Diagnostics;

[JsonSerializable(typeof(BenchmarkRunResult))]
internal sealed partial class BenchmarkHistoryJson : JsonSerializerContext;
