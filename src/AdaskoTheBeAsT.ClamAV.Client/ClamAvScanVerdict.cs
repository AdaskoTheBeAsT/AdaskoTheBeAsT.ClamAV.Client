using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Normalized fail-closed verdict produced by a ClamAV scan operation.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<ClamAvScanVerdict>))]
public enum ClamAvScanVerdict
{
    /// <summary>The entire payload was scanned and no threats or blocking heuristics were detected.</summary>
    Clean = 0,

    /// <summary>One or more malware signatures matched the payload.</summary>
    Infected = 1,

    /// <summary>Scanning could not verify the entire payload (for example size limit, encrypted archive, or length mismatch).</summary>
    Incomplete = 2,

    /// <summary>The daemon could not be contacted, timed out, failed TLS authentication, or returned a protocol error.</summary>
    Failed = 3,
}
