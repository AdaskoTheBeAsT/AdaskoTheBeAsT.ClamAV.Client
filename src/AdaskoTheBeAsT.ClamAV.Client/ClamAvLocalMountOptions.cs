namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Configuration for scanning regular files on a shared read-only mount via <c>zSCAN</c> or <c>zCONTSCAN</c>.
/// </summary>
public sealed class ClamAvLocalMountOptions
{
    /// <summary>
    /// Explicit opt-in required before <see cref="IClamAvClient.ScanLocalFileAsync"/> will issue path-based scans.
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Root directory as seen by this .NET process. All requested relative paths are jailed under this directory.
    /// </summary>
    public string? LocalRootDirectory { get; set; }

    /// <summary>
    /// Optional corresponding root directory as seen inside the <c>clamd</c> container or host
    /// (for example <c>/mnt/staging</c> when <see cref="LocalRootDirectory"/> is <c>D:\staging</c>).
    /// When omitted, the canonical <see cref="LocalRootDirectory"/> is sent to <c>clamd</c>.
    /// </summary>
    public string? DaemonRootDirectory { get; set; }

    /// <summary>
    /// When <see langword="true"/>, sends <c>zCONTSCAN</c> instead of <c>zSCAN</c> so <c>clamd</c> reports all findings.
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool UseContScan { get; set; }

    internal ClamAvLocalMountOptions Clone() =>
        new()
        {
            Enabled = Enabled,
            LocalRootDirectory = LocalRootDirectory,
            DaemonRootDirectory = DaemonRootDirectory,
            UseContScan = UseContScan,
        };
}
