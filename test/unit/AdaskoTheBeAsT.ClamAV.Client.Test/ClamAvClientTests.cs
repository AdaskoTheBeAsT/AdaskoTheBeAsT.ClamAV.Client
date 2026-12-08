#pragma warning disable IDISP013, IDISP016, IDISP017, SCS0018, SEC0116 // Unit tests manage isolated temp directories and verify ObjectDisposedException / exception paths.

using System;
using System.Buffers.Binary;
using System.IO;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.ClamAV.Client.Test.Helpers;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.Test;

public sealed class ClamAvClientTests : IDisposable
{
    private static readonly byte[] _oneBytePayload = [1];
    private static readonly byte[] _twoBytePayload = [1, 2];

    private readonly string _tempRoot;

    public ClamAvClientTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "clamav-client-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public async Task ScanBytesAsyncSendsFramedZInstreamAndReturnsCleanVerdictAsync()
    {
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueResponse("stream: OK");

        var options = new ClamAvClientOptions
        {
            ChunkSize = ClamAvClientOptions.MinimumChunkSize,
        };
        using var client = new ClamAvClient(options, factory);
        var payload = new byte[ClamAvClientOptions.MinimumChunkSize + 37];
        Array.Fill(payload, (byte)'A');

        var result = await client.ScanBytesAsync(payload, TestContext.Current.CancellationToken);

        result.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        result.FailureCode.Should().Be(ClamAvFailureCode.None);
        result.ScannedBytes.Should().Be(payload.Length);
        result.ScanMode.Should().Be(ClamAvScanMode.InStream);
        result.TransportMode.Should().Be(ClamAvTransportMode.Tcp);
        result.Findings.Should().BeEmpty();

        var wire = factory.GetWrittenBytes(0);
        var expectedCommand = "zINSTREAM\0"u8.ToArray();
        wire.AsSpan(0, expectedCommand.Length).ToArray().Should().Equal(expectedCommand);

        var chunk1Length = BinaryPrimitives.ReadInt32BigEndian(wire.AsSpan(expectedCommand.Length, 4));
        chunk1Length.Should().Be(ClamAvClientOptions.MinimumChunkSize);

        var chunk2HeaderOffset = expectedCommand.Length + 4 + chunk1Length;
        var chunk2Length = BinaryPrimitives.ReadInt32BigEndian(wire.AsSpan(chunk2HeaderOffset, 4));
        chunk2Length.Should().Be(37);

        var zeroHeaderOffset = chunk2HeaderOffset + 4 + 37;
        BinaryPrimitives.ReadInt32BigEndian(wire.AsSpan(zeroHeaderOffset, 4)).Should().Be(0);
        wire.Should().HaveCount(zeroHeaderOffset + 4);
    }

    [Fact]
    public async Task ScanBytesAsyncSupportsMultiRecordNullDelimitedAllMatchResponseAsync()
    {
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueRawResponse(
            "stream: Win.Test.SigOne FOUND\0stream: Win.Test.SigTwo FOUND\0"u8.ToArray());

        using var client = new ClamAvClient(new ClamAvClientOptions(), factory);
        var result = await client.ScanBytesAsync("test"u8.ToArray(), TestContext.Current.CancellationToken);

        result.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        result.Findings.Should().HaveCount(2);
        result.Findings[0].SignatureName.Should().Be("Win.Test.SigOne");
        result.Findings[1].SignatureName.Should().Be("Win.Test.SigTwo");
    }

    [Fact]
    public async Task ScanBytesAsyncFailsClosedWhenPayloadExceedsMaximumFileBytesWithoutConnectingAsync()
    {
        var factory = new RecordingClamAvConnectionFactory();
        var options = new ClamAvClientOptions
        {
            MaximumFileBytes = 10,
        };
        using var client = new ClamAvClient(options, factory);

        var result = await client.ScanBytesAsync(new byte[11], TestContext.Current.CancellationToken);

        result.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        result.FailureCode.Should().Be(ClamAvFailureCode.PayloadTooLarge);
        result.ScannedBytes.Should().Be(11);
        factory.ConnectAttempts.Should().Be(0);
    }

    [Fact]
    public async Task ScanBytesAsyncReadsEarlyDaemonSizeLimitErrorWhenWriteThrowsIoExceptionAsync()
    {
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueRawResponse(
            "INSTREAM size limit exceeded. ERROR\0"u8.ToArray(),
            failWriteAfterBytes: 16);

        using var client = new ClamAvClient(new ClamAvClientOptions(), factory);
        var result = await client.ScanBytesAsync(new byte[128], TestContext.Current.CancellationToken);

        result.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        result.FailureCode.Should().Be(ClamAvFailureCode.PayloadTooLarge);
        result.RawResponse.Should().Be("INSTREAM size limit exceeded. ERROR");
    }

    [Fact]
    public async Task ScanBytesAsyncAttachesVersionWhenIncludeVersionInResultsIsEnabledAsync()
    {
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueResponse("ClamAV 1.4.2/27541/Thu Feb 20 08:15:30 2025");
        factory.EnqueueResponse("stream: OK");

        var options = new ClamAvClientOptions
        {
            IncludeVersionInResults = true,
        };
        using var client = new ClamAvClient(options, factory);

        var result = await client.ScanBytesAsync("hello"u8.ToArray(), TestContext.Current.CancellationToken);

        result.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        result.EngineVersion.Should().Be("1.4.2");
        result.SignatureDatabaseVersion.Should().Be("27541");
    }

    [Fact]
    public async Task ScanBytesAsyncMapsTransportAndProtocolFailuresFailClosedAsync()
    {
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueException(new SocketException((int)SocketError.ConnectionRefused));
        factory.EnqueueException(new AuthenticationException("TLS failed"));
        factory.EnqueueException(new TimeoutException("Timed out"));
        factory.EnqueueResponse("stream: OK", appendNullTerminator: false);
        factory.EnqueueResponse(new string('X', 2048));

        var options = new ClamAvClientOptions
        {
            MaxResponseBytes = 1024,
        };
        using var client = new ClamAvClient(options, factory);
        var ct = TestContext.Current.CancellationToken;

        var unavailable = await client.ScanBytesAsync(_oneBytePayload, ct);
        var authFailed = await client.ScanBytesAsync(_oneBytePayload, ct);
        var timedOut = await client.ScanBytesAsync(_oneBytePayload, ct);
        var truncated = await client.ScanBytesAsync(_oneBytePayload, ct);
        var oversizedReply = await client.ScanBytesAsync(_oneBytePayload, ct);

        unavailable.Should()
            .Match<ClamAvScanResult>(r =>
                r.Verdict == ClamAvScanVerdict.Failed && r.FailureCode == ClamAvFailureCode.DaemonUnavailable);
        authFailed.Should()
            .Match<ClamAvScanResult>(r =>
                r.Verdict == ClamAvScanVerdict.Failed && r.FailureCode == ClamAvFailureCode.AuthenticationFailed);
        timedOut.Should()
            .Match<ClamAvScanResult>(r =>
                r.Verdict == ClamAvScanVerdict.Failed && r.FailureCode == ClamAvFailureCode.ScanTimeout);
        truncated.Should()
            .Match<ClamAvScanResult>(r =>
                r.Verdict == ClamAvScanVerdict.Failed && r.FailureCode == ClamAvFailureCode.ProtocolError);
        oversizedReply.Should()
            .Match<ClamAvScanResult>(r =>
                r.Verdict == ClamAvScanVerdict.Failed && r.FailureCode == ClamAvFailureCode.ProtocolError);
    }

    [Fact]
    public async Task ScanBytesAsyncMapsInternalTimeoutToScanTimeoutAndPropagatesCallerCancellationAsync()
    {
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueDelay(TimeSpan.FromSeconds(5));

        var options = new ClamAvClientOptions
        {
            ScanTimeout = TimeSpan.FromMilliseconds(50),
        };
        using var client = new ClamAvClient(options, factory);

        var timedOut = await client.ScanBytesAsync(_twoBytePayload, TestContext.Current.CancellationToken);
        timedOut.Verdict.Should().Be(ClamAvScanVerdict.Failed);
        timedOut.FailureCode.Should().Be(ClamAvFailureCode.ScanTimeout);

        using var callerCts = new CancellationTokenSource();
        await callerCts.CancelAsync();

        var act = () => client.ScanBytesAsync(_twoBytePayload, callerCts.Token);
        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task ScanStreamAsyncEnforcesUnknownAndFixedLengthLimitsAndMismatchesAsync()
    {
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueResponse("stream: OK");
        factory.EnqueueResponse("stream: OK");
        factory.EnqueueResponse("stream: OK");
        factory.EnqueueResponse("stream: OK");
        factory.EnqueueResponse("stream: OK");

        var options = new ClamAvClientOptions
        {
            MaximumFileBytes = 16,
        };
        using var client = new ClamAvClient(options, factory);
        var ct = TestContext.Current.CancellationToken;

        await using var exactLimit = new MemoryStream(new byte[16]);
        var exactOk = await client.ScanStreamAsync(exactLimit, expectedLength: null, ct);
        exactOk.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        exactOk.ScannedBytes.Should().Be(16);

        await using var overLimit = new MemoryStream(new byte[17]);
        var overResult = await client.ScanStreamAsync(overLimit, expectedLength: null, ct);
        overResult.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        overResult.FailureCode.Should().Be(ClamAvFailureCode.PayloadTooLarge);

        await using var exactFixed = new MemoryStream(new byte[10]);
        var fixedOk = await client.ScanStreamAsync(exactFixed, expectedLength: 10, ct);
        fixedOk.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        fixedOk.ScannedBytes.Should().Be(10);

        await using var tooShort = new MemoryStream(new byte[8]);
        var shortResult = await client.ScanStreamAsync(tooShort, expectedLength: 10, ct);
        shortResult.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        shortResult.FailureCode.Should().Be(ClamAvFailureCode.LengthMismatch);

        await using var tooLong = new MemoryStream(new byte[11]);
        var longResult = await client.ScanStreamAsync(tooLong, expectedLength: 10, ct);
        longResult.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        longResult.FailureCode.Should().Be(ClamAvFailureCode.LengthMismatch);

        await using var hugeDeclared = new MemoryStream(new byte[1]);
        var hugeResult = await client.ScanStreamAsync(hugeDeclared, expectedLength: 17, ct);
        hugeResult.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        hugeResult.FailureCode.Should().Be(ClamAvFailureCode.PayloadTooLarge);
    }

    [Fact]
    public async Task ScanStreamAsyncReadsEarlyDaemonReplyOnWriteResetAndFailsFastOnSourceReadFaultAsync()
    {
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueRawResponse(
            "INSTREAM size limit exceeded. ERROR\0"u8.ToArray(),
            failWriteAfterBytes: 12);
        factory.EnqueueResponse("stream: OK");

        using var client = new ClamAvClient(new ClamAvClientOptions(), factory);
        var ct = TestContext.Current.CancellationToken;

        await using var payload = new MemoryStream(new byte[64]);
        var earlyError = await client.ScanStreamAsync(payload, expectedLength: 64, ct);
        earlyError.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        earlyError.FailureCode.Should().Be(ClamAvFailureCode.PayloadTooLarge);

        await using var faultingSource = new FaultingReadStream(new IOException("Source disk fault"));
        var sourceFault = await client.ScanStreamAsync(faultingSource, expectedLength: null, ct);
        sourceFault.Verdict.Should().Be(ClamAvScanVerdict.Failed);
        sourceFault.FailureCode.Should().Be(ClamAvFailureCode.DaemonUnavailable);
        sourceFault.ErrorMessage.Should().Contain("Source disk fault");
    }

    [Fact]
    public async Task ScanStreamAsyncValidatesArgumentsAsync()
    {
        using var client = new ClamAvClient(new ClamAvClientOptions(), new RecordingClamAvConnectionFactory());
        var ct = TestContext.Current.CancellationToken;

        await FluentActions.Invoking(() => client.ScanStreamAsync(source: null!, cancellationToken: ct))
            .Should()
            .ThrowAsync<ArgumentNullException>();

        await using var ms = new MemoryStream();
        await FluentActions.Invoking(() => client.ScanStreamAsync(ms, expectedLength: -1, cancellationToken: ct))
            .Should()
            .ThrowAsync<ArgumentOutOfRangeException>();
    }

    [Fact]
    public async Task ScanLocalFileAsyncThrowsWhenDisabledAsync()
    {
        using var client = new ClamAvClient(new ClamAvClientOptions(), new RecordingClamAvConnectionFactory());

        var act = () => client.ScanLocalFileAsync(
            "sample.bin",
            cancellationToken: TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    [Fact]
    public async Task ScanLocalFileAsyncSendsZScanAndZContScanWithDaemonRootMappingAsync()
    {
        var filePath = Path.Combine(_tempRoot, "doc.txt");
        await File.WriteAllTextAsync(filePath, "hello clamav", TestContext.Current.CancellationToken);

        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueResponse("/mnt/staging/doc.txt: OK");

        var scanOptions = new ClamAvClientOptions
        {
            LocalMount = new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
                DaemonRootDirectory = "/mnt/staging",
                UseContScan = false,
            },
        };

        using var scanClient = new ClamAvClient(scanOptions, factory);
        var scanResult = await scanClient.ScanLocalFileAsync(
            "doc.txt",
            expectedLength: 12,
            TestContext.Current.CancellationToken);

        scanResult.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        scanResult.ScanMode.Should().Be(ClamAvScanMode.LocalMountScan);
        factory.GetWrittenUtf8(0).Should().Be("zSCAN /mnt/staging/doc.txt\0");

        var contFactory = new RecordingClamAvConnectionFactory();
        contFactory.EnqueueRawResponse(
            "/mnt/staging/doc.txt: Win.Test.A FOUND\0/mnt/staging/doc.txt: Win.Test.B FOUND\0"u8.ToArray());

        var contOptions = new ClamAvClientOptions
        {
            LocalMount = new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
                DaemonRootDirectory = "/mnt/staging",
                UseContScan = true,
            },
        };

        using var contClient = new ClamAvClient(contOptions, contFactory);
        var contResult = await contClient.ScanLocalFileAsync(
            "doc.txt",
            cancellationToken: TestContext.Current.CancellationToken);

        contResult.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        contResult.ScanMode.Should().Be(ClamAvScanMode.LocalMountContScan);
        contResult.Findings.Should().HaveCount(2);
        contFactory.GetWrittenUtf8(0).Should().Be("zCONTSCAN /mnt/staging/doc.txt\0");
    }

    [Fact]
    public async Task ScanLocalFileAsyncDetectsToctouForCleanButNeverDowngradesInfectedAsync()
    {
        var cleanPath = Path.Combine(_tempRoot, "clean-mutating.bin");
        await File.WriteAllBytesAsync(cleanPath, [1, 2, 3, 4], TestContext.Current.CancellationToken);

        var infectedPath = Path.Combine(_tempRoot, "infected-mutating.bin");
        await File.WriteAllBytesAsync(infectedPath, [9, 8, 7, 6], TestContext.Current.CancellationToken);

        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueResponse(
            "/scan/clean-mutating.bin: OK",
            onWriteComplete: () => File.WriteAllBytes(cleanPath, [1, 2, 3, 4, 5, 6]));
        factory.EnqueueResponse(
            "/scan/infected-mutating.bin: Eicar-Signature FOUND",
            onWriteComplete: () => File.WriteAllBytes(infectedPath, [1]));

        var options = new ClamAvClientOptions
        {
            LocalMount = new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
                DaemonRootDirectory = "/scan",
            },
        };

        using var client = new ClamAvClient(options, factory);
        var ct = TestContext.Current.CancellationToken;

        var cleanToctou = await client.ScanLocalFileAsync("clean-mutating.bin", cancellationToken: ct);
        cleanToctou.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        cleanToctou.FailureCode.Should().Be(ClamAvFailureCode.LengthMismatch);

        var infectedToctou = await client.ScanLocalFileAsync("infected-mutating.bin", cancellationToken: ct);
        infectedToctou.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        infectedToctou.PrimarySignatureName.Should().Be("Eicar-Signature");
    }

    [Fact]
    public async Task ScanLocalFileAsyncValidatesPathLengthAndMaximumFileBytesBeforeConnectingAsync()
    {
        var filePath = Path.Combine(_tempRoot, "bounded.bin");
        await File.WriteAllBytesAsync(filePath, new byte[20], TestContext.Current.CancellationToken);

        var factory = new RecordingClamAvConnectionFactory();
        var options = new ClamAvClientOptions
        {
            MaximumFileBytes = 10,
            LocalMount = new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
            },
        };

        using var client = new ClamAvClient(options, factory);
        var ct = TestContext.Current.CancellationToken;

        var traversal = await client.ScanLocalFileAsync("../secret.txt", cancellationToken: ct);
        var lengthMismatch = await client.ScanLocalFileAsync("bounded.bin", expectedLength: 5, cancellationToken: ct);
        var tooLarge = await client.ScanLocalFileAsync("bounded.bin", expectedLength: 20, cancellationToken: ct);

        traversal.Verdict.Should().Be(ClamAvScanVerdict.Failed);
        traversal.FailureCode.Should().Be(ClamAvFailureCode.InvalidPath);
        lengthMismatch.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        lengthMismatch.FailureCode.Should().Be(ClamAvFailureCode.LengthMismatch);
        tooLarge.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        tooLarge.FailureCode.Should().Be(ClamAvFailureCode.PayloadTooLarge);
        factory.ConnectAttempts.Should().Be(0);
    }

    [Fact]
    public async Task PingVersionStatsAndHealthCheckWorkWithVersionCacheAsync()
    {
        var timeProvider = new StubTimeProvider(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueResponse("PONG");
        factory.EnqueueResponse("UNEXPECTED");
        factory.EnqueueException(new SocketException((int)SocketError.ConnectionRefused));
        factory.EnqueueResponse("ClamAV 1.4.2/27541/Thu Feb 20 08:15:30 2025");
        factory.EnqueueResponse("ClamAV 1.4.2/27542/Fri Feb 21 08:15:30 2025");
        factory.EnqueueResponse("POOLS: 1\nSTATE: VALID PRIMARY\nEND");
        factory.EnqueueResponse("PONG");

        var options = new ClamAvClientOptions
        {
            VersionCacheDuration = TimeSpan.FromMinutes(5),
        };

        using var client = new ClamAvClient(options, factory, timeProvider: timeProvider);
        var ct = TestContext.Current.CancellationToken;

        (await client.PingAsync(ct)).Should().BeTrue();
        factory.GetWrittenUtf8(0).Should().Be("zPING\0");
        (await client.PingAsync(ct)).Should().BeFalse();
        (await client.PingAsync(ct)).Should().BeFalse();

        var v1 = await client.GetVersionAsync(cancellationToken: ct);
        v1.SignatureDatabaseVersion.Should().Be("27541");

        // Cached within TTL: no new connection made.
        var v1Cached = await client.GetVersionAsync(cancellationToken: ct);
        v1Cached.SignatureDatabaseVersion.Should().Be("27541");

        // Advance past TTL: refreshes from clamd.
        timeProvider.Advance(TimeSpan.FromMinutes(6));
        var v2 = await client.GetVersionAsync(cancellationToken: ct);
        v2.SignatureDatabaseVersion.Should().Be("27542");

        var stats = await client.GetStatsAsync(ct);
        stats.Should().Contain("POOLS: 1");

        var health = await client.CheckHealthAsync(ct);
        health.IsHealthy.Should().BeTrue();
        health.Version.Should().NotBeNull();
        health.Version.SignatureDatabaseVersion.Should().Be("27542");
    }

    [Fact]
    public async Task CheckHealthAsyncReturnsHealthyWhenPingSucceedsButVersionFailsAndUnhealthyWhenPingFailsAsync()
    {
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueResponse("PONG");
        factory.EnqueueException(new IOException("Version failed"));
        factory.EnqueueException(new SocketException((int)SocketError.ConnectionRefused));

        using var client = new ClamAvClient(new ClamAvClientOptions(), factory);
        var ct = TestContext.Current.CancellationToken;

        var degradedHealthy = await client.CheckHealthAsync(ct);
        degradedHealthy.IsHealthy.Should().BeTrue();
        degradedHealthy.Version.Should().BeNull();

        var unhealthy = await client.CheckHealthAsync(ct);
        unhealthy.IsHealthy.Should().BeFalse();
        unhealthy.ErrorMessage.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task ReloadAsyncSendsZReloadInvalidatesVersionCacheAndRejectsUnexpectedReplyAsync()
    {
        var timeProvider = new StubTimeProvider(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));
        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueResponse("ClamAV 1.4.2/27541/Thu Feb 20 08:15:30 2025");
        factory.EnqueueResponse("RELOADING");
        factory.EnqueueResponse("ClamAV 1.4.2/27542/Fri Feb 21 08:15:30 2025");
        factory.EnqueueResponse("UNEXPECTED ERROR");

        var options = new ClamAvClientOptions
        {
            VersionCacheDuration = TimeSpan.FromMinutes(10),
        };

        using var client = new ClamAvClient(options, factory, timeProvider: timeProvider);
        var ct = TestContext.Current.CancellationToken;

        var before = await client.GetVersionAsync(cancellationToken: ct);
        before.SignatureDatabaseVersion.Should().Be("27541");

        await client.ReloadAsync(ct);
        factory.GetWrittenUtf8(1).Should().Be("zRELOAD\0");

        // ReloadAsync invalidated the version cache even though the 10-minute TTL has not elapsed.
        var after = await client.GetVersionAsync(cancellationToken: ct);
        after.SignatureDatabaseVersion.Should().Be("27542");

        await FluentActions.Invoking(() => client.ReloadAsync(ct))
            .Should()
            .ThrowAsync<InvalidOperationException>();
    }

    [Fact]
    public async Task DisposedClientThrowsObjectDisposedExceptionAsync()
    {
        var client = new ClamAvClient(new ClamAvClientOptions(), new RecordingClamAvConnectionFactory());
        client.Dispose();
        client.Dispose();

        var ct = TestContext.Current.CancellationToken;
        await FluentActions.Invoking(() => client.PingAsync(ct)).Should().ThrowAsync<ObjectDisposedException>();
        await FluentActions.Invoking(() => client.ScanBytesAsync(_oneBytePayload, ct))
            .Should()
            .ThrowAsync<ObjectDisposedException>();
        await FluentActions.Invoking(() => client.GetVersionAsync(cancellationToken: ct))
            .Should()
            .ThrowAsync<ObjectDisposedException>();
        await FluentActions.Invoking(() => client.GetStatsAsync(ct)).Should().ThrowAsync<ObjectDisposedException>();
        await FluentActions.Invoking(() => client.ReloadAsync(ct)).Should().ThrowAsync<ObjectDisposedException>();
        await FluentActions.Invoking(() => client.CheckHealthAsync(ct)).Should().ThrowAsync<ObjectDisposedException>();
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }
}
