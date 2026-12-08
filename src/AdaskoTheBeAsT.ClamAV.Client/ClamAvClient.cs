using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Thread-safe, security-hardened .NET client for ClamAV <c>clamd</c>.
/// Supports TCP, TLS/mTLS, and Unix domain socket transports, <c>zINSTREAM</c> streaming,
/// confined read-only local mount <c>zSCAN</c>/<c>zCONTSCAN</c>, operational commands, and structured verdicts.
/// </summary>
public sealed class ClamAvClient
    : IClamAvClient,
        IDisposable
{
    private const string InStreamResponsePrefix = "stream";
    private const string PingMetricName = "ping";
    private const string VersionMetricName = "version";
    private const string StatsMetricName = "stats";
    private const string ReloadMetricName = "reload";

    private static readonly byte[] _instreamCommand = "zINSTREAM\0"u8.ToArray();
    private static readonly byte[] _pingCommand = "zPING\0"u8.ToArray();
    private static readonly byte[] _versionCommand = "zVERSION\0"u8.ToArray();
    private static readonly byte[] _statsCommand = "zSTATS\0"u8.ToArray();
    private static readonly byte[] _reloadCommand = "zRELOAD\0"u8.ToArray();
    private static readonly byte[] _zeroChunkHeader = [0, 0, 0, 0];
    private static readonly TimeSpan _earlyErrorReadTimeout = TimeSpan.FromMilliseconds(500);

    private static readonly Action<ILogger, Exception?> _logVersionWarning =
        LoggerMessage.Define(
            LogLevel.Warning,
            new EventId(1001, nameof(_logVersionWarning)),
            "Failed to refresh ClamAV zVERSION metadata.");

    private readonly ClamAvClientOptions _options;
    private readonly IClamAvConnectionFactory _connectionFactory;
    private readonly ClamAvLocalPathResolver? _localPathResolver;
    private readonly ILogger<ClamAvClient> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _versionLock = new(1, 1);

    private CachedVersionEntry? _cachedVersion;
    private int _disposed;

    public ClamAvClient(
        ClamAvClientOptions options,
        ILogger<ClamAvClient>? logger = null,
        TimeProvider? timeProvider = null)
        : this(options, ClamAvConnectionFactory.Instance, logger, timeProvider)
    {
    }

    [ActivatorUtilitiesConstructor]
    public ClamAvClient(
        IOptions<ClamAvClientOptions> options,
        ILogger<ClamAvClient>? logger = null,
        TimeProvider? timeProvider = null)
        : this(
            (options ?? throw new ArgumentNullException(nameof(options))).Value,
            ClamAvConnectionFactory.Instance,
            logger,
            timeProvider)
    {
    }

    internal ClamAvClient(
        ClamAvClientOptions options,
        IClamAvConnectionFactory connectionFactory,
        ILogger<ClamAvClient>? logger = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(connectionFactory);

        var copy = options.Clone();
        copy.Validate();

        _options = copy;
        _connectionFactory = connectionFactory;
        _localPathResolver = copy.LocalMount.Enabled
            ? new ClamAvLocalPathResolver(copy.LocalMount)
            : null;
        _logger = logger ?? NullLogger<ClamAvClient>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public long MaximumFileBytes => _options.MaximumFileBytes;

    /// <inheritdoc />
    public async Task<ClamAvScanResult> ScanBytesAsync(
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var startTimestamp = Stopwatch.GetTimestamp();
        using var activity = ClamAvTelemetry.StartScanActivity(_options.TransportMode, ClamAvScanMode.InStream);

        if (payload.Length > _options.MaximumFileBytes)
        {
            var tooLarge = BuildFailureResult(
                ClamAvScanVerdict.Incomplete,
                ClamAvFailureCode.PayloadTooLarge,
                ClamAvScanMode.InStream,
                payload.Length,
                startTimestamp,
                GetCachedVersionSnapshot(),
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Payload length {payload.Length} exceeds configured MaximumFileBytes {_options.MaximumFileBytes}."));
            ClamAvTelemetry.RecordScanResult(activity, tooLarge);
            return tooLarge;
        }

        var version = await ResolveVersionForScanAsync(cancellationToken).ConfigureAwait(false);
        var result = await ExecuteInstreamBytesAsync(payload, version, startTimestamp, cancellationToken)
            .ConfigureAwait(false);
        ClamAvTelemetry.RecordScanResult(activity, result);
        return result;
    }

    /// <inheritdoc />
    public async Task<ClamAvScanResult> ScanStreamAsync(
        Stream source,
        long? expectedLength = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(source);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (expectedLength.HasValue
            && expectedLength.Value < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(expectedLength),
                expectedLength.Value,
                "Expected length cannot be negative.");
        }

        var startTimestamp = Stopwatch.GetTimestamp();
        using var activity = ClamAvTelemetry.StartScanActivity(_options.TransportMode, ClamAvScanMode.InStream);

        if (expectedLength.HasValue
            && expectedLength.Value > _options.MaximumFileBytes)
        {
            var tooLarge = BuildFailureResult(
                ClamAvScanVerdict.Incomplete,
                ClamAvFailureCode.PayloadTooLarge,
                ClamAvScanMode.InStream,
                expectedLength.Value,
                startTimestamp,
                GetCachedVersionSnapshot(),
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Expected length {expectedLength.Value} exceeds configured MaximumFileBytes {_options.MaximumFileBytes}."));
            ClamAvTelemetry.RecordScanResult(activity, tooLarge);
            return tooLarge;
        }

        var version = await ResolveVersionForScanAsync(cancellationToken).ConfigureAwait(false);
        var result = await ExecuteInstreamStreamAsync(
                source,
                expectedLength,
                version,
                startTimestamp,
                cancellationToken)
            .ConfigureAwait(false);
        ClamAvTelemetry.RecordScanResult(activity, result);
        return result;
    }

    /// <inheritdoc />
    public async Task<ClamAvScanResult> ScanLocalFileAsync(
        string relativePath,
        long? expectedLength = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (_localPathResolver is null)
        {
            throw new InvalidOperationException(
                "Local mount scanning is disabled. Set ClamAvClientOptions.LocalMount.Enabled = true and configure LocalRootDirectory.");
        }

        if (expectedLength.HasValue
            && expectedLength.Value < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(expectedLength),
                expectedLength.Value,
                "Expected length cannot be negative.");
        }

        var scanMode = _options.LocalMount.UseContScan
            ? ClamAvScanMode.LocalMountContScan
            : ClamAvScanMode.LocalMountScan;
        var startTimestamp = Stopwatch.GetTimestamp();
        using var activity = ClamAvTelemetry.StartScanActivity(_options.TransportMode, scanMode);

        if (!TryPrepareLocalFile(
                relativePath,
                expectedLength,
                scanMode,
                startTimestamp,
                out var resolved,
                out var earlyFailure))
        {
            ClamAvTelemetry.RecordScanResult(activity, earlyFailure);
            return earlyFailure;
        }

        var version = await ResolveVersionForScanAsync(cancellationToken).ConfigureAwait(false);
        var result = await ExecuteLocalMountScanAsync(resolved, scanMode, version, startTimestamp, cancellationToken)
            .ConfigureAwait(false);
        ClamAvTelemetry.RecordScanResult(activity, result);
        return result;
    }

    /// <inheritdoc />
    public async Task<bool> PingAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        try
        {
            var reply = await SendCommandAsync(_pingCommand, _options.CommandTimeout, cancellationToken)
                .ConfigureAwait(false);
            var ok = string.Equals(reply.Trim(), "PONG", StringComparison.Ordinal);
            ClamAvTelemetry.RecordCommand(PingMetricName, _options.TransportMode, ok);
            return ok;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (IsTransportOrProtocolException(ex))
        {
            ClamAvTelemetry.RecordCommand(PingMetricName, _options.TransportMode, succeeded: false);
            return false;
        }
    }

    /// <inheritdoc />
    public async Task<ClamAvVersionInfo> GetVersionAsync(
        bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (!forceRefresh
            && TryGetFreshCachedVersion(out var cached))
        {
            return cached;
        }

        await _versionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!forceRefresh
                && TryGetFreshCachedVersion(out cached))
            {
                return cached;
            }

            var raw = await SendCommandAsync(_versionCommand, _options.CommandTimeout, cancellationToken)
                .ConfigureAwait(false);
            var parsed = ClamAvProtocolParser.ParseVersionResponse(raw);
            Volatile.Write(ref _cachedVersion, new CachedVersionEntry(parsed, _timeProvider.GetUtcNow()));
            ClamAvTelemetry.RecordCommand(VersionMetricName, _options.TransportMode, succeeded: true);
            return parsed;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            ClamAvTelemetry.RecordCommand(VersionMetricName, _options.TransportMode, succeeded: false);
            throw;
        }
        finally
        {
            _versionLock.Release();
        }
    }

    /// <inheritdoc />
    public async Task<string> GetStatsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        try
        {
            var response = await SendCommandAsync(_statsCommand, _options.CommandTimeout, cancellationToken)
                .ConfigureAwait(false);
            ClamAvTelemetry.RecordCommand(StatsMetricName, _options.TransportMode, succeeded: true);
            return response;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            ClamAvTelemetry.RecordCommand(StatsMetricName, _options.TransportMode, succeeded: false);
            throw;
        }
    }

    /// <inheritdoc />
    public async Task ReloadAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        try
        {
            var response = await SendCommandAsync(_reloadCommand, _options.CommandTimeout, cancellationToken)
                .ConfigureAwait(false);
            if (!string.Equals(response.Trim(), "RELOADING", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"ClamAV returned unexpected reply to zRELOAD: '{response}'."));
            }

            Volatile.Write(ref _cachedVersion, value: null);
            ClamAvTelemetry.RecordCommand(ReloadMetricName, _options.TransportMode, succeeded: true);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            ClamAvTelemetry.RecordCommand(ReloadMetricName, _options.TransportMode, succeeded: false);
            throw;
        }
    }

    /// <inheritdoc />
    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification =
            "Health probes must convert daemon/network faults into an unhealthy status instead of crashing callers.")]
    public async Task<ClamAvHealthStatus> CheckHealthAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var startTimestamp = Stopwatch.GetTimestamp();
        try
        {
            var pong = await PingAsync(cancellationToken).ConfigureAwait(false);
            if (!pong)
            {
                return new ClamAvHealthStatus
                {
                    IsHealthy = false,
                    Latency = Stopwatch.GetElapsedTime(startTimestamp),
                    ErrorMessage = "ClamAV did not respond with PONG.",
                };
            }

            ClamAvVersionInfo? version = null;
            try
            {
                version = await GetVersionAsync(forceRefresh: false, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (IsTransportOrProtocolException(ex))
            {
                _logVersionWarning(_logger, ex);
            }

            return new ClamAvHealthStatus
            {
                IsHealthy = true,
                Version = version,
                Latency = Stopwatch.GetElapsedTime(startTimestamp),
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new ClamAvHealthStatus
            {
                IsHealthy = false,
                Latency = Stopwatch.GetElapsedTime(startTimestamp),
                ErrorMessage = ex.Message,
            };
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _versionLock.Dispose();
    }

    private static bool IsTransportOrProtocolException(Exception exception) =>
        exception is IOException
            or SocketException
            or AuthenticationException
            or TimeoutException
            or OperationCanceledException
            or InvalidOperationException;

    private static async Task WriteChunkToDaemonAsync(
        Stream daemonStream,
        byte[] header,
        ReadOnlyMemory<byte> chunk,
        TransferProgress progress,
        CancellationToken token)
    {
        try
        {
            BinaryPrimitives.WriteInt32BigEndian(header, chunk.Length);
            await daemonStream.WriteAsync(header, token).ConfigureAwait(false);
            await daemonStream.WriteAsync(chunk, token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or SocketException)
        {
            progress.FailedDuringDaemonWrite = true;
            throw;
        }
    }

    private static async Task WriteZeroChunkToDaemonAsync(
        Stream daemonStream,
        TransferProgress progress,
        CancellationToken token)
    {
        try
        {
            await daemonStream.WriteAsync(_zeroChunkHeader, token).ConfigureAwait(false);
            await daemonStream.FlushAsync(token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or SocketException)
        {
            progress.FailedDuringDaemonWrite = true;
            throw;
        }
    }

    [SuppressMessage(
        "Usage",
        "VSTHRD003:Avoid awaiting foreign Tasks",
        Justification = "Task is created and owned by the caller within the same async scope.")]
    private static async Task<string?> TryObserveEarlyDaemonResponseAsync(
        Task<string> responseTask,
        CancellationToken scanToken)
    {
        try
        {
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(scanToken);
            readCts.CancelAfter(_earlyErrorReadTimeout);
            return await responseTask.WaitAsync(readCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsTransportOrProtocolException(ex))
        {
            return null;
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification =
            "Cleanup path cancels and observes an unawaited concurrent reader task to prevent unobserved task exceptions.")]
    [SuppressMessage(
        "Usage",
        "VSTHRD003:Avoid awaiting foreign Tasks",
        Justification = "Task is created and owned by the caller within the same async scope.")]
    private static async Task CancelAndObserveAsync(
        CancellationTokenSource responseCts,
        Task<string> responseTask)
    {
        if (!responseTask.IsCompleted)
        {
            await responseCts.CancelAsync().ConfigureAwait(false);
        }

        try
        {
            _ = await responseTask.ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _ = ex;
        }
    }

    private bool TryPrepareLocalFile(
        string relativePath,
        long? expectedLength,
        ClamAvScanMode scanMode,
        long startTimestamp,
        out ResolvedClamAvFile resolved,
        [NotNullWhen(false)] out ClamAvScanResult? earlyFailure)
    {
        if (!_localPathResolver!.TryResolve(relativePath, out resolved, out var pathFailure, out var pathError))
        {
            earlyFailure = BuildFailureResult(
                ClamAvScanVerdict.Failed,
                pathFailure,
                scanMode,
                0,
                startTimestamp,
                GetCachedVersionSnapshot(),
                pathError ?? "Local file path validation failed.");
            return false;
        }

        if (expectedLength.HasValue
            && resolved.Length != expectedLength.Value)
        {
            earlyFailure = BuildFailureResult(
                ClamAvScanVerdict.Incomplete,
                ClamAvFailureCode.LengthMismatch,
                scanMode,
                resolved.Length,
                startTimestamp,
                GetCachedVersionSnapshot(),
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Local file length {resolved.Length} does not match expected length {expectedLength.Value}."));
            return false;
        }

        if (resolved.Length > _options.MaximumFileBytes)
        {
            earlyFailure = BuildFailureResult(
                ClamAvScanVerdict.Incomplete,
                ClamAvFailureCode.PayloadTooLarge,
                scanMode,
                resolved.Length,
                startTimestamp,
                GetCachedVersionSnapshot(),
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Local file length {resolved.Length} exceeds configured MaximumFileBytes {_options.MaximumFileBytes}."));
            return false;
        }

        earlyFailure = null;
        return true;
    }

    private async Task<ClamAvScanResult> ExecuteInstreamBytesAsync(
        ReadOnlyMemory<byte> payload,
        ClamAvVersionInfo? version,
        long startTimestamp,
        CancellationToken cancellationToken)
    {
        using var scanCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        scanCts.CancelAfter(_options.ScanTimeout);
        var scanToken = scanCts.Token;

        try
        {
            var connection = await ConnectWithDeadlineAsync(scanToken).ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                var daemonStream = connection.Stream;
                await daemonStream.WriteAsync(_instreamCommand, scanToken).ConfigureAwait(false);

                using var responseCts = CancellationTokenSource.CreateLinkedTokenSource(scanToken);
                var responseTask = ReadScanResponseAsync(daemonStream, responseCts.Token);
                try
                {
                    var earlyResponse = await SendBytesChunksAsync(daemonStream, payload, responseTask, scanToken)
                        .ConfigureAwait(false);
                    var raw = earlyResponse ?? await responseTask.ConfigureAwait(false);

                    return ClamAvProtocolParser.ParseScanResponse(
                        raw,
                        InStreamResponsePrefix,
                        _options.TransportMode,
                        ClamAvScanMode.InStream,
                        payload.Length,
                        Stopwatch.GetElapsedTime(startTimestamp),
                        version);
                }
                finally
                {
                    await CancelAndObserveAsync(responseCts, responseTask).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (IsTransportOrProtocolException(ex))
        {
            return MapTransportException(ex, ClamAvScanMode.InStream, payload.Length, startTimestamp, version);
        }
    }

    private async Task<ClamAvScanResult> ExecuteInstreamStreamAsync(
        Stream source,
        long? expectedLength,
        ClamAvVersionInfo? version,
        long startTimestamp,
        CancellationToken cancellationToken)
    {
        using var scanCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        scanCts.CancelAfter(_options.ScanTimeout);
        var scanToken = scanCts.Token;
        var progress = new TransferProgress();

        try
        {
            var connection = await ConnectWithDeadlineAsync(scanToken).ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                var daemonStream = connection.Stream;
                await daemonStream.WriteAsync(_instreamCommand, scanToken).ConfigureAwait(false);

                using var responseCts = CancellationTokenSource.CreateLinkedTokenSource(scanToken);
                var responseTask = ReadScanResponseAsync(daemonStream, responseCts.Token);
                try
                {
                    var sendResult = await SendStreamChunksAsync(
                            source,
                            daemonStream,
                            expectedLength,
                            progress,
                            responseTask,
                            scanToken)
                        .ConfigureAwait(false);

                    return await FinalizeStreamScanAsync(
                            responseTask,
                            sendResult,
                            progress.BytesSent,
                            version,
                            startTimestamp)
                        .ConfigureAwait(false);
                }
                finally
                {
                    await CancelAndObserveAsync(responseCts, responseTask).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (IsTransportOrProtocolException(ex))
        {
            return MapTransportException(ex, ClamAvScanMode.InStream, progress.BytesSent, startTimestamp, version);
        }
    }

    [SuppressMessage(
        "Usage",
        "VSTHRD003:Avoid awaiting foreign Tasks",
        Justification = "Response task is created and owned within the same zINSTREAM scan scope.")]
    private async Task<ClamAvScanResult> FinalizeStreamScanAsync(
        Task<string> responseTask,
        StreamSendOutcome sendResult,
        long bytesSent,
        ClamAvVersionInfo? version,
        long startTimestamp)
    {
        if (sendResult.EarlyDaemonResponse is not null)
        {
            return ClamAvProtocolParser.ParseScanResponse(
                sendResult.EarlyDaemonResponse,
                InStreamResponsePrefix,
                _options.TransportMode,
                ClamAvScanMode.InStream,
                bytesSent,
                Stopwatch.GetElapsedTime(startTimestamp),
                version);
        }

        if (sendResult.FailureCode != ClamAvFailureCode.None)
        {
            return BuildFailureResult(
                ClamAvScanVerdict.Incomplete,
                sendResult.FailureCode,
                ClamAvScanMode.InStream,
                bytesSent,
                startTimestamp,
                version,
                sendResult.ErrorMessage ?? "Stream length validation failed.");
        }

        var raw = await responseTask.ConfigureAwait(false);
        return ClamAvProtocolParser.ParseScanResponse(
            raw,
            InStreamResponsePrefix,
            _options.TransportMode,
            ClamAvScanMode.InStream,
            bytesSent,
            Stopwatch.GetElapsedTime(startTimestamp),
            version);
    }

    private async Task<ClamAvScanResult> ExecuteLocalMountScanAsync(
        ResolvedClamAvFile resolved,
        ClamAvScanMode scanMode,
        ClamAvVersionInfo? version,
        long startTimestamp,
        CancellationToken cancellationToken)
    {
        using var scanCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        scanCts.CancelAfter(_options.ScanTimeout);
        var scanToken = scanCts.Token;

        var commandPrefix = scanMode == ClamAvScanMode.LocalMountContScan ? "zCONTSCAN " : "zSCAN ";
        var commandBytes = Encoding.UTF8.GetBytes(commandPrefix + resolved.DaemonPath + "\0");

        try
        {
            var connection = await ConnectWithDeadlineAsync(scanToken).ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                var daemonStream = connection.Stream;
                await daemonStream.WriteAsync(commandBytes, scanToken).ConfigureAwait(false);
                await daemonStream.FlushAsync(scanToken).ConfigureAwait(false);
                var raw = await ReadScanResponseAsync(daemonStream, scanToken).ConfigureAwait(false);
                var parsed = ClamAvProtocolParser.ParseScanResponse(
                    raw,
                    resolved.DaemonPath,
                    _options.TransportMode,
                    scanMode,
                    resolved.Length,
                    Stopwatch.GetElapsedTime(startTimestamp),
                    version);

                // Never downgrade an Infected verdict, but verify a Clean file did not mutate during scanning (TOCTOU).
                if (parsed.Verdict == ClamAvScanVerdict.Clean
                    && !ClamAvLocalPathResolver.VerifyUnchangedAfterScan(resolved))
                {
                    return BuildFailureResult(
                        ClamAvScanVerdict.Incomplete,
                        ClamAvFailureCode.LengthMismatch,
                        scanMode,
                        resolved.Length,
                        startTimestamp,
                        version,
                        "Target local file was modified, resized, or removed during scanning.");
                }

                return parsed;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (IsTransportOrProtocolException(ex))
        {
            return MapTransportException(ex, scanMode, resolved.Length, startTimestamp, version);
        }
    }

    [SuppressMessage(
        "Usage",
        "VSTHRD003:Avoid awaiting foreign Tasks",
        Justification = "Response task is created and owned within the same zINSTREAM scan scope.")]
    private async Task<string?> SendBytesChunksAsync(
        Stream daemonStream,
        ReadOnlyMemory<byte> payload,
        Task<string> responseTask,
        CancellationToken token)
    {
        var header = new byte[4];
        var offset = 0;
        var chunkSize = _options.ChunkSize;

        try
        {
            while (offset < payload.Length)
            {
                var count = Math.Min(chunkSize, payload.Length - offset);
                BinaryPrimitives.WriteInt32BigEndian(header, count);
                await daemonStream.WriteAsync(header, token).ConfigureAwait(false);
                await daemonStream.WriteAsync(payload.Slice(offset, count), token).ConfigureAwait(false);
                offset += count;
            }

            await daemonStream.WriteAsync(_zeroChunkHeader, token).ConfigureAwait(false);
            await daemonStream.FlushAsync(token).ConfigureAwait(false);
            return null;
        }
        catch (Exception ex) when (ex is IOException or SocketException)
        {
            var earlyReply = await TryObserveEarlyDaemonResponseAsync(responseTask, token).ConfigureAwait(false);
            if (earlyReply is not null)
            {
                return earlyReply;
            }

            throw;
        }
    }

    [SuppressMessage(
        "Usage",
        "VSTHRD003:Avoid awaiting foreign Tasks",
        Justification = "Response task is created and owned within the same zINSTREAM scan scope.")]
    private async Task<StreamSendOutcome> SendStreamChunksAsync(
        Stream source,
        Stream daemonStream,
        long? expectedLength,
        TransferProgress progress,
        Task<string> responseTask,
        CancellationToken token)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(_options.ChunkSize);
        var header = new byte[4];

        try
        {
            return expectedLength.HasValue
                ? await SendFixedLengthStreamAsync(
                        source,
                        daemonStream,
                        buffer,
                        header,
                        expectedLength.Value,
                        progress,
                        token)
                    .ConfigureAwait(false)
                : await SendUnknownLengthStreamAsync(source, daemonStream, buffer, header, progress, token)
                    .ConfigureAwait(false);
        }
        catch (Exception ex) when (progress.FailedDuringDaemonWrite && ex is IOException or SocketException)
        {
            var earlyReply = await TryObserveEarlyDaemonResponseAsync(responseTask, token).ConfigureAwait(false);
            if (earlyReply is not null)
            {
                return new StreamSendOutcome(ClamAvFailureCode.None, ErrorMessage: null, earlyReply);
            }

            throw;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private async Task<StreamSendOutcome> SendFixedLengthStreamAsync(
        Stream source,
        Stream daemonStream,
        byte[] buffer,
        byte[] header,
        long expectedLength,
        TransferProgress progress,
        CancellationToken token)
    {
        var remaining = expectedLength;

        while (remaining > 0)
        {
            var toRead = (int)Math.Min(_options.ChunkSize, remaining);
            var read = await source.ReadAsync(buffer.AsMemory(0, toRead), token).ConfigureAwait(false);
            if (read == 0)
            {
                return new StreamSendOutcome(
                    ClamAvFailureCode.LengthMismatch,
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Stream ended after {progress.BytesSent} bytes, fewer than expected {expectedLength} bytes."),
                    EarlyDaemonResponse: null);
            }

            await WriteChunkToDaemonAsync(daemonStream, header, buffer.AsMemory(0, read), progress, token)
                .ConfigureAwait(false);
            remaining -= read;
            progress.BytesSent += read;
        }

        // Verify no trailing unverified bytes exist past expectedLength.
        if (await source.ReadAsync(buffer.AsMemory(0, 1), token).ConfigureAwait(false) != 0)
        {
            return new StreamSendOutcome(
                ClamAvFailureCode.LengthMismatch,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Stream yielded more bytes than expected length {expectedLength}."),
                EarlyDaemonResponse: null);
        }

        await WriteZeroChunkToDaemonAsync(daemonStream, progress, token).ConfigureAwait(false);
        return new StreamSendOutcome(ClamAvFailureCode.None, ErrorMessage: null, EarlyDaemonResponse: null);
    }

    private async Task<StreamSendOutcome> SendUnknownLengthStreamAsync(
        Stream source,
        Stream daemonStream,
        byte[] buffer,
        byte[] header,
        TransferProgress progress,
        CancellationToken token)
    {
        var limit = _options.MaximumFileBytes;

        while (true)
        {
            var remainingBudget = limit - progress.BytesSent;
            var toRead = remainingBudget == 0
                ? 1
                : (int)Math.Min(_options.ChunkSize, remainingBudget);

            var read = await source.ReadAsync(buffer.AsMemory(0, toRead), token).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (remainingBudget == 0)
            {
                return new StreamSendOutcome(
                    ClamAvFailureCode.PayloadTooLarge,
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Stream payload exceeded configured MaximumFileBytes {limit}."),
                    EarlyDaemonResponse: null);
            }

            await WriteChunkToDaemonAsync(daemonStream, header, buffer.AsMemory(0, read), progress, token)
                .ConfigureAwait(false);
            progress.BytesSent += read;
        }

        await WriteZeroChunkToDaemonAsync(daemonStream, progress, token).ConfigureAwait(false);
        return new StreamSendOutcome(ClamAvFailureCode.None, ErrorMessage: null, EarlyDaemonResponse: null);
    }

    private async Task<string> SendCommandAsync(
        byte[] command,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        using var commandCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        commandCts.CancelAfter(timeout);
        var token = commandCts.Token;

        try
        {
            var connection = await ConnectWithDeadlineAsync(token).ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                var daemonStream = connection.Stream;
                await daemonStream.WriteAsync(command, token).ConfigureAwait(false);
                await daemonStream.FlushAsync(token).ConfigureAwait(false);
                return await ReadNullTerminatedResponseAsync(daemonStream, token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                string.Create(CultureInfo.InvariantCulture, $"ClamAV command timed out after {timeout}."),
                ex);
        }
    }

    private async Task<IClamAvConnection> ConnectWithDeadlineAsync(CancellationToken operationToken)
    {
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(operationToken);
        connectCts.CancelAfter(_options.ConnectTimeout);
        return await _connectionFactory.ConnectAsync(_options, connectCts.Token).ConfigureAwait(false);
    }

    private async Task<string> ReadScanResponseAsync(
        Stream connection,
        CancellationToken token)
    {
        var maxBytes = _options.MaxResponseBytes;
        var buffer = ArrayPool<byte>.Shared.Rent(maxBytes + 1);
        var used = 0;

        try
        {
            while (used <= maxBytes)
            {
                int read;
                try
                {
                    read = await connection.ReadAsync(buffer.AsMemory(used, maxBytes + 1 - used), token)
                        .ConfigureAwait(false);
                }
                catch (Exception ex) when (used > 0 && buffer[used - 1] == 0 && ex is IOException or SocketException)
                {
                    // clamd may close with TCP RST right after writing a complete NUL-terminated error
                    // (for example, when rejecting an oversized zINSTREAM while client bytes are in flight).
                    break;
                }

                if (read == 0)
                {
                    break;
                }

                used += read;
            }

            if (used > maxBytes)
            {
                throw new InvalidOperationException(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"ClamAV response exceeded configured MaxResponseBytes ({maxBytes})."));
            }

            if (used == 0
                || buffer[used - 1] != 0)
            {
                throw new InvalidOperationException(
                    "ClamAV closed the connection before sending a NUL-terminated response.");
            }

            var payloadLength = used - 1;
            for (var i = 0; i < payloadLength; i++)
            {
                if (buffer[i] == 0)
                {
                    buffer[i] = (byte)'\n';
                }
            }

            return Encoding.UTF8.GetString(buffer, 0, payloadLength);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private async Task<string> ReadNullTerminatedResponseAsync(
        Stream connection,
        CancellationToken token)
    {
        var maxBytes = _options.MaxResponseBytes;
        var buffer = ArrayPool<byte>.Shared.Rent(maxBytes);
        var used = 0;

        try
        {
            while (used < maxBytes)
            {
                var read = await connection.ReadAsync(buffer.AsMemory(used, maxBytes - used), token)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    throw new InvalidOperationException(
                        "ClamAV closed the connection before sending a NUL-terminated response.");
                }

                var terminator = Array.IndexOf(buffer, (byte)0, used, read);
                if (terminator >= 0)
                {
                    if (terminator != used + read - 1)
                    {
                        throw new InvalidOperationException(
                            "ClamAV returned unexpected trailing bytes after the NUL terminator.");
                    }

                    return Encoding.UTF8.GetString(buffer, 0, terminator);
                }

                used += read;
            }

            throw new InvalidOperationException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"ClamAV response exceeded configured MaxResponseBytes ({maxBytes})."));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private async Task<ClamAvVersionInfo?> ResolveVersionForScanAsync(CancellationToken cancellationToken)
    {
        if (TryGetFreshCachedVersion(out var cached))
        {
            return cached;
        }

        if (!_options.IncludeVersionInResults)
        {
            return GetCachedVersionSnapshot();
        }

        try
        {
            return await GetVersionAsync(forceRefresh: false, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (IsTransportOrProtocolException(ex))
        {
            _logVersionWarning(_logger, ex);
            return GetCachedVersionSnapshot();
        }
    }

    private bool TryGetFreshCachedVersion([NotNullWhen(true)] out ClamAvVersionInfo? version)
    {
        var snapshot = Volatile.Read(ref _cachedVersion);
        if (snapshot is not null
            && _options.VersionCacheDuration > TimeSpan.Zero
            && _timeProvider.GetUtcNow() - snapshot.CachedAtUtc < _options.VersionCacheDuration)
        {
            version = snapshot.Version;
            return true;
        }

        version = null;
        return false;
    }

    private ClamAvVersionInfo? GetCachedVersionSnapshot() => Volatile.Read(ref _cachedVersion)?.Version;

    private ClamAvScanResult MapTransportException(
        Exception exception,
        ClamAvScanMode scanMode,
        long scannedBytes,
        long startTimestamp,
        ClamAvVersionInfo? version)
    {
        var failureCode = exception switch
        {
            AuthenticationException => ClamAvFailureCode.AuthenticationFailed,
            OperationCanceledException or TimeoutException => ClamAvFailureCode.ScanTimeout,
            InvalidOperationException => ClamAvFailureCode.ProtocolError,
            _ => ClamAvFailureCode.DaemonUnavailable,
        };

        return BuildFailureResult(
            ClamAvScanVerdict.Failed,
            failureCode,
            scanMode,
            scannedBytes,
            startTimestamp,
            version,
            exception.Message);
    }

    private ClamAvScanResult BuildFailureResult(
        ClamAvScanVerdict verdict,
        ClamAvFailureCode failureCode,
        ClamAvScanMode scanMode,
        long scannedBytes,
        long startTimestamp,
        ClamAvVersionInfo? version,
        string errorMessage) =>
        new()
        {
            Verdict = verdict,
            FailureCode = failureCode,
            ScannedBytes = scannedBytes,
            EngineVersion = version?.EngineVersion,
            SignatureDatabaseVersion = version?.SignatureDatabaseVersion,
            TransportMode = _options.TransportMode,
            ScanMode = scanMode,
            Duration = Stopwatch.GetElapsedTime(startTimestamp),
            ErrorMessage = errorMessage,
        };

    private readonly record struct StreamSendOutcome(
        ClamAvFailureCode FailureCode,
        string? ErrorMessage,
        string? EarlyDaemonResponse);

    private sealed record CachedVersionEntry(
        ClamAvVersionInfo Version,
        DateTimeOffset CachedAtUtc);

    private sealed class TransferProgress
    {
        public long BytesSent { get; set; }

        public bool FailedDuringDaemonWrite { get; set; }
    }
}
