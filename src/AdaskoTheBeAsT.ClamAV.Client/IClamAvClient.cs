using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Client interface for scanning payloads and querying health or version metadata from a ClamAV <c>clamd</c> daemon.
/// </summary>
public interface IClamAvClient
{
    /// <summary>Verified maximum payload size in bytes accepted by this client.</summary>
    long MaximumFileBytes { get; }

    /// <summary>Scans an in-memory byte buffer using <c>zINSTREAM</c>.</summary>
    Task<ClamAvScanResult> ScanBytesAsync(
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Scans a stream using <c>zINSTREAM</c>. Does not dispose <paramref name="source"/>.
    /// When <paramref name="expectedLength"/> is provided, verifies that the stream yields exactly that many bytes before accepting a clean verdict.
    /// </summary>
    Task<ClamAvScanResult> ScanStreamAsync(
        Stream source,
        long? expectedLength = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Scans a regular file under the configured <see cref="ClamAvLocalMountOptions.LocalRootDirectory"/> using
    /// <c>zSCAN</c> (or <c>zCONTSCAN</c> when enabled). Requires <see cref="ClamAvLocalMountOptions.Enabled"/> to be <see langword="true"/>.
    /// </summary>
    Task<ClamAvScanResult> ScanLocalFileAsync(
        string relativePath,
        long? expectedLength = null,
        CancellationToken cancellationToken = default);

    /// <summary>Sends <c>zPING</c> and returns <see langword="true"/> when <c>clamd</c> answers <c>PONG</c>.</summary>
    Task<bool> PingAsync(CancellationToken cancellationToken = default);

    /// <summary>Queries <c>zVERSION</c> and returns parsed engine and signature database metadata (cached per options).</summary>
    Task<ClamAvVersionInfo> GetVersionAsync(
        bool forceRefresh = false,
        CancellationToken cancellationToken = default);

    /// <summary>Queries <c>zSTATS</c> and returns the raw NUL-stripped statistics payload.</summary>
    Task<string> GetStatsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Sends <c>zRELOAD</c> to instruct <c>clamd</c> to reload signature databases from its configured
    /// <c>DatabaseDirectory</c> asynchronously, and invalidates this client's cached version metadata.
    /// </summary>
    Task ReloadAsync(CancellationToken cancellationToken = default);

    /// <summary>Runs a combined <c>zPING</c> and <c>zVERSION</c> readiness check without throwing on daemon faults.</summary>
    Task<ClamAvHealthStatus> CheckHealthAsync(CancellationToken cancellationToken = default);
}
