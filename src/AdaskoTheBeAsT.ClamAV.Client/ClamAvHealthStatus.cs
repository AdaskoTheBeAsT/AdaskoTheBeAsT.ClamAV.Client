using System;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Result of a ClamAV readiness probe combining <c>zPING</c> and optional <c>zVERSION</c>.
/// </summary>
public sealed record ClamAvHealthStatus
{
    /// <summary>True when <c>clamd</c> responded with <c>PONG</c>.</summary>
    public bool IsHealthy { get; init; }

    /// <summary>Parsed daemon version information when retrieved.</summary>
    public ClamAvVersionInfo? Version { get; init; }

    /// <summary>Round-trip latency of the health probe.</summary>
    public TimeSpan Latency { get; init; }

    /// <summary>Error description when <see cref="IsHealthy"/> is <see langword="false"/>.</summary>
    public string? ErrorMessage { get; init; }
}
