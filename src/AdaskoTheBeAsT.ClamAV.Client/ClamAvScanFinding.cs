namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// A single signature or heuristic finding reported by <c>clamd</c>.
/// </summary>
public sealed record ClamAvScanFinding
{
    /// <summary>Exact signature or heuristic identifier reported by <c>clamd</c>.</summary>
    public required string SignatureName { get; init; }

    /// <summary>Leading signature category prefix before the first dot (for example <c>Win</c> or <c>Heuristics</c>), when present.</summary>
    public string? Category { get; init; }

    /// <summary>True when the finding belongs to ClamAV's <c>Heuristics.*</c> namespace.</summary>
    public bool IsHeuristic { get; init; }
}
