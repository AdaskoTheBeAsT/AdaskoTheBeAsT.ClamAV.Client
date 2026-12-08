using System;
using System.Globalization;
using System.IO;
using System.Linq;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Configuration options for <see cref="ClamAvClient"/>.
/// </summary>
public sealed class ClamAvClientOptions
{
    /// <summary>Default configuration section name used by <c>AddClamAvClient(IConfiguration)</c>.</summary>
    public const string DefaultSectionName = "ClamAv";

    /// <summary>Default <c>clamd</c> TCP port.</summary>
    public const int DefaultPort = 3310;

    /// <summary>Default maximum payload size in bytes (25 MiB, matching <c>clamd</c>'s default <c>StreamMaxLength</c>).</summary>
    public const long DefaultMaximumFileBytes = 25L * 1024 * 1024;

    /// <summary>Hard upper bound supported by <c>clamd</c>'s 32-bit framing and scanner limits (2 GiB).</summary>
    public const long AbsoluteMaximumFileBytes = 2L * 1024 * 1024 * 1024;

    /// <summary>Default chunk size used by <c>zINSTREAM</c> (128 KiB).</summary>
    public const int DefaultChunkSize = 128 * 1024;

    /// <summary>Minimum allowed <c>zINSTREAM</c> chunk size (4 KiB).</summary>
    public const int MinimumChunkSize = 4 * 1024;

    /// <summary>Maximum allowed <c>zINSTREAM</c> chunk size (4 MiB).</summary>
    public const int MaximumChunkSize = 4 * 1024 * 1024;

    /// <summary>Default maximum NUL-terminated response length accepted from <c>clamd</c> (64 KiB).</summary>
    public const int DefaultMaxResponseBytes = 64 * 1024;

    /// <summary>Transport used to contact <c>clamd</c>. Defaults to <see cref="ClamAvTransportMode.Tcp"/>.</summary>
    public ClamAvTransportMode TransportMode { get; set; } = ClamAvTransportMode.Tcp;

    /// <summary>Host name or IP address for <see cref="ClamAvTransportMode.Tcp"/> and <see cref="ClamAvTransportMode.Tls"/>.</summary>
    public string Host { get; set; } = "127.0.0.1";

    /// <summary>TCP port for <see cref="ClamAvTransportMode.Tcp"/> and <see cref="ClamAvTransportMode.Tls"/>. Defaults to 3310.</summary>
    public int Port { get; set; } = DefaultPort;

    /// <summary>Unix domain socket path for <see cref="ClamAvTransportMode.UnixDomainSocket"/> (for example <c>/run/clamav/clamd.ctl</c>).</summary>
    public string? UnixSocketPath { get; set; }

    /// <summary>
    /// Verified per-file maximum size enforced by the deployed <c>clamd</c> (<c>StreamMaxLength</c>, <c>MaxFileSize</c>, <c>MaxScanSize</c>).
    /// Payloads exceeding this value fail closed as <see cref="ClamAvScanVerdict.Incomplete"/> without transmitting.
    /// </summary>
    public long MaximumFileBytes { get; set; } = DefaultMaximumFileBytes;

    /// <summary>Deadline for establishing the socket and TLS handshake.</summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Total deadline for connecting, scanning, and receiving the verdict.</summary>
    public TimeSpan ScanTimeout { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>Deadline for lightweight operational commands (<c>zPING</c>, <c>zVERSION</c>, <c>zSTATS</c>).</summary>
    public TimeSpan CommandTimeout { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>Chunk size in bytes sent per frame during <c>zINSTREAM</c>.</summary>
    public int ChunkSize { get; set; } = DefaultChunkSize;

    /// <summary>Maximum number of bytes read for a single NUL-terminated response from <c>clamd</c>.</summary>
    public int MaxResponseBytes { get; set; } = DefaultMaxResponseBytes;

    /// <summary>
    /// When <see langword="true"/>, ensures <c>zVERSION</c> is fetched (subject to <see cref="VersionCacheDuration"/>)
    /// and attached to every <see cref="ClamAvScanResult"/>. When <see langword="false"/>, cached version metadata is
    /// still attached if already populated without issuing an extra round trip.
    /// </summary>
    public bool IncludeVersionInResults { get; set; }

    /// <summary>How long parsed <c>zVERSION</c> metadata is cached before refreshing. Defaults to 5 minutes.</summary>
    public TimeSpan VersionCacheDuration { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>TLS settings used when <see cref="TransportMode"/> is <see cref="ClamAvTransportMode.Tls"/>.</summary>
    public ClamAvTlsOptions Tls { get; set; } = new();

    /// <summary>Opt-in read-only local mount scanning settings (<c>zSCAN</c> / <c>zCONTSCAN</c>).</summary>
    public ClamAvLocalMountOptions LocalMount { get; set; } = new();

    /// <summary>Validates all configured values and throws <see cref="InvalidOperationException"/> on invalid settings.</summary>
    public void Validate()
    {
        ValidateTransport();
        ValidateLimitsAndTimeouts();
        ValidateNestedOptions();
    }

    internal ClamAvClientOptions Clone() =>
        new()
        {
            TransportMode = TransportMode,
            Host = Host,
            Port = Port,
            UnixSocketPath = UnixSocketPath,
            MaximumFileBytes = MaximumFileBytes,
            ConnectTimeout = ConnectTimeout,
            ScanTimeout = ScanTimeout,
            CommandTimeout = CommandTimeout,
            ChunkSize = ChunkSize,
            MaxResponseBytes = MaxResponseBytes,
            IncludeVersionInResults = IncludeVersionInResults,
            VersionCacheDuration = VersionCacheDuration,
            Tls = Tls?.Clone() ?? new ClamAvTlsOptions(),
            LocalMount = LocalMount?.Clone() ?? new ClamAvLocalMountOptions(),
        };

    private static void ValidateDuration(
        TimeSpan value,
        TimeSpan max,
        string propertyName)
    {
        if (value <= TimeSpan.Zero
            || value > max)
        {
            throw new InvalidOperationException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"{propertyName} must be greater than zero and at most {max}."));
        }
    }

    private void ValidateTransport()
    {
        if (!Enum.IsDefined(TransportMode))
        {
            throw new InvalidOperationException(
                string.Create(CultureInfo.InvariantCulture, $"Unsupported ClamAV TransportMode '{TransportMode}'."));
        }

        if (TransportMode is ClamAvTransportMode.Tcp or ClamAvTransportMode.Tls)
        {
            if (string.IsNullOrWhiteSpace(Host))
            {
                throw new InvalidOperationException("Configure a non-empty ClamAV Host for TCP/TLS transport.");
            }

            if (Port is < 1 or > 65535)
            {
                throw new InvalidOperationException(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"ClamAV Port must be between 1 and 65535 (actual: {Port})."));
            }

            return;
        }

        if (string.IsNullOrWhiteSpace(UnixSocketPath))
        {
            throw new InvalidOperationException("Configure a non-empty UnixSocketPath for UnixDomainSocket transport.");
        }
    }

    private void ValidateLimitsAndTimeouts()
    {
        if (MaximumFileBytes is <= 0 or > AbsoluteMaximumFileBytes)
        {
            throw new InvalidOperationException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"MaximumFileBytes must be between 1 and {AbsoluteMaximumFileBytes}."));
        }

        ValidateDuration(ConnectTimeout, TimeSpan.FromMinutes(10), nameof(ConnectTimeout));
        ValidateDuration(ScanTimeout, TimeSpan.FromHours(1), nameof(ScanTimeout));
        ValidateDuration(CommandTimeout, TimeSpan.FromMinutes(10), nameof(CommandTimeout));

        if (VersionCacheDuration < TimeSpan.Zero
            || VersionCacheDuration > TimeSpan.FromDays(1))
        {
            throw new InvalidOperationException("VersionCacheDuration must be between 0 and 24 hours.");
        }

        if (ChunkSize is < MinimumChunkSize or > MaximumChunkSize)
        {
            throw new InvalidOperationException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"ChunkSize must be between {MinimumChunkSize} and {MaximumChunkSize} bytes."));
        }

        if (MaxResponseBytes is < 1024 or > 1024 * 1024)
        {
            throw new InvalidOperationException("MaxResponseBytes must be between 1024 and 1048576 bytes.");
        }
    }

    private void ValidateNestedOptions()
    {
        if (Tls is null)
        {
            throw new InvalidOperationException("Tls options cannot be null.");
        }

        if (LocalMount is null)
        {
            throw new InvalidOperationException("LocalMount options cannot be null.");
        }

        if (!LocalMount.Enabled)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(LocalMount.LocalRootDirectory))
        {
            throw new InvalidOperationException(
                "Configure LocalMount.LocalRootDirectory when LocalMount.Enabled is true.");
        }

        if (LocalMount.LocalRootDirectory.Any(static ch => ch < 0x20))
        {
            throw new InvalidOperationException("LocalMount.LocalRootDirectory cannot contain control characters.");
        }

        if (!string.IsNullOrWhiteSpace(LocalMount.DaemonRootDirectory)
            && LocalMount.DaemonRootDirectory.Any(static ch => ch < 0x20))
        {
            throw new InvalidOperationException("LocalMount.DaemonRootDirectory cannot contain control characters.");
        }

        _ = Path.GetFullPath(LocalMount.LocalRootDirectory.Trim());
    }
}
