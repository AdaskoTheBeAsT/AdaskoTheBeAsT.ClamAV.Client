using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Structured verdict and diagnostic metadata for a ClamAV scan operation.
/// </summary>
public sealed record ClamAvScanResult
{
    /// <summary>Normalized fail-closed verdict.</summary>
    public required ClamAvScanVerdict Verdict { get; init; }

    /// <summary>Structured failure or incomplete reason code.</summary>
    public ClamAvFailureCode FailureCode { get; init; }

    /// <summary>All signatures or heuristics reported by <c>clamd</c>.</summary>
    public IReadOnlyList<ClamAvScanFinding> Findings { get; init; } = [];

    /// <summary>Number of bytes verified and scanned.</summary>
    public long ScannedBytes { get; init; }

    /// <summary>ClamAV engine version when cached or requested.</summary>
    public string? EngineVersion { get; init; }

    /// <summary>Active ClamAV signature database version when cached or requested.</summary>
    public string? SignatureDatabaseVersion { get; init; }

    /// <summary>Transport used to communicate with <c>clamd</c>.</summary>
    public ClamAvTransportMode TransportMode { get; init; }

    /// <summary>Protocol command mode used for this scan.</summary>
    public ClamAvScanMode ScanMode { get; init; }

    /// <summary>End-to-end duration of the scan operation.</summary>
    public TimeSpan Duration { get; init; }

    /// <summary>Raw NUL-stripped response received from <c>clamd</c>, when available.</summary>
    public string? RawResponse { get; init; }

    /// <summary>Human-readable diagnostic summary for incomplete or failed scans.</summary>
    public string? ErrorMessage { get; init; }

    /// <summary>True when <see cref="Verdict"/> is <see cref="ClamAvScanVerdict.Clean"/>.</summary>
    [JsonIgnore]
    public bool IsClean => Verdict == ClamAvScanVerdict.Clean;

    /// <summary>True when <see cref="Verdict"/> is <see cref="ClamAvScanVerdict.Infected"/>.</summary>
    [JsonIgnore]
    public bool IsInfected => Verdict == ClamAvScanVerdict.Infected;

    /// <summary>First reported signature name, if any finding exists.</summary>
    [JsonIgnore]
    public string? PrimarySignatureName => Findings.Count > 0 ? Findings[0].SignatureName : null;
}
