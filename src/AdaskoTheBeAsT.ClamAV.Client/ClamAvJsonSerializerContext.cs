using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// AOT-friendly <see cref="System.Text.Json"/> source-generated serializer context for ClamAV client contracts.
/// </summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ClamAvTransportMode))]
[JsonSerializable(typeof(ClamAvScanMode))]
[JsonSerializable(typeof(ClamAvScanVerdict))]
[JsonSerializable(typeof(ClamAvFailureCode))]
[JsonSerializable(typeof(ClamAvVersionInfo))]
[JsonSerializable(typeof(ClamAvScanFinding))]
[JsonSerializable(typeof(ClamAvScanResult))]
[JsonSerializable(typeof(ClamAvHealthStatus))]
public sealed partial class ClamAvJsonSerializerContext : JsonSerializerContext;
