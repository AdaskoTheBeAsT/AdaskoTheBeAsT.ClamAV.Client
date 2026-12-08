using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Machine-readable reason code accompanying non-clean or failed ClamAV scan verdicts.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<ClamAvFailureCode>))]
public enum ClamAvFailureCode
{
    /// <summary>No failure occurred.</summary>
    None = 0,

    /// <summary>The payload exceeded the configured <c>MaximumFileBytes</c> or daemon <c>StreamMaxLength</c>.</summary>
    PayloadTooLarge = 1,

    /// <summary>The daemon reported <c>Heuristics.Limits.Exceeded*</c> while unpacking or inspecting the payload.</summary>
    HeuristicsLimitsExceeded = 2,

    /// <summary>The daemon reported <c>Heuristics.Encrypted*</c> for encrypted content that could not be inspected.</summary>
    EncryptedContent = 3,

    /// <summary>The actual byte count or file metadata changed or did not match the expected length.</summary>
    LengthMismatch = 4,

    /// <summary>The requested local mount path failed confinement, traversal, or reparse-point validation.</summary>
    InvalidPath = 5,

    /// <summary>The target file for local mount scanning was not found locally or by <c>clamd</c>.</summary>
    FileNotFound = 6,

    /// <summary>Connecting, transmitting, or waiting for the daemon verdict exceeded the configured timeout.</summary>
    ScanTimeout = 7,

    /// <summary>The daemon connection failed, was refused, or reset unexpectedly.</summary>
    DaemonUnavailable = 8,

    /// <summary>The daemon returned an unexpected, malformed, truncated, or error protocol reply.</summary>
    ProtocolError = 9,

    /// <summary>TLS handshake or certificate validation failed.</summary>
    AuthenticationFailed = 10,
}
