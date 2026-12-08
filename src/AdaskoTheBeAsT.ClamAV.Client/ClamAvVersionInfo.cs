using System;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Parsed version metadata returned by <c>clamd</c>'s <c>zVERSION</c> command.
/// </summary>
public sealed record ClamAvVersionInfo
{
    /// <summary>Raw NUL-stripped reply returned by <c>clamd</c>.</summary>
    public required string RawVersion { get; init; }

    /// <summary>ClamAV engine version (for example <c>1.4.2</c>).</summary>
    public string? EngineVersion { get; init; }

    /// <summary>Main/daily signature database build number (for example <c>27541</c>).</summary>
    public string? SignatureDatabaseVersion { get; init; }

    /// <summary>Raw timestamp segment from <c>zVERSION</c>, if present.</summary>
    public string? SignatureDatabaseTimestampRaw { get; init; }

    /// <summary>Parsed UTC timestamp of the active signature database, if parseable.</summary>
    public DateTimeOffset? SignatureDatabaseTimestampUtc { get; init; }
}
