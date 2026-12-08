using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.ClamAV.Client.Test.Helpers;

internal sealed class RecordingClamAvConnectionFactory : IClamAvConnectionFactory
{
    private readonly ConcurrentQueue<Func<ClamAvClientOptions, CancellationToken, Task<IClamAvConnection>>> _handlers =
        new();

    private readonly List<InMemoryDuplexStream> _streams = [];
    private readonly Lock _sync = new();

    public int ConnectionCount
    {
        get
        {
            lock (_sync)
            {
                return _streams.Count;
            }
        }
    }

    public int ConnectAttempts { get; private set; }

    public void EnqueueResponse(
        string response,
        bool appendNullTerminator = true,
        Action? onWriteComplete = null)
    {
        var payload = appendNullTerminator ? response + "\0" : response;
        EnqueueRawResponse(Encoding.UTF8.GetBytes(payload), onWriteComplete: onWriteComplete);
    }

    public void EnqueueRawResponse(
        byte[] responseBytes,
        int failWriteAfterBytes = -1,
        Exception? writeException = null,
        Action? onWriteComplete = null)
    {
        _handlers.Enqueue((
            _,
            _) =>
        {
#pragma warning disable IDISP001 // Owned and disposed by ClamAvConnection on caller await using.
            var stream = new InMemoryDuplexStream(responseBytes, failWriteAfterBytes, writeException, onWriteComplete);
#pragma warning restore IDISP001
            lock (_sync)
            {
                _streams.Add(stream);
            }

            return Task.FromResult<IClamAvConnection>(new ClamAvConnection(stream));
        });
    }

    public void EnqueueException(Exception exception)
    {
        _handlers.Enqueue((
            _,
            _) => Task.FromException<IClamAvConnection>(exception));
    }

    public void EnqueueDelay(TimeSpan delay)
    {
        _handlers.Enqueue(async (
            _,
            ct) =>
        {
            await Task.Delay(delay, ct);
#pragma warning disable IDISP001 // Owned and disposed by ClamAvConnection on caller await using.
            var stream = new InMemoryDuplexStream("stream: OK\0"u8.ToArray());
#pragma warning restore IDISP001
            return new ClamAvConnection(stream);
        });
    }

    public byte[] GetWrittenBytes(int connectionIndex)
    {
        lock (_sync)
        {
            return _streams[connectionIndex].GetWrittenBytes();
        }
    }

    public string GetWrittenUtf8(int connectionIndex) => Encoding.UTF8.GetString(GetWrittenBytes(connectionIndex));

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership transfers to caller.")]
    public Task<IClamAvConnection> ConnectAsync(
        ClamAvClientOptions options,
        CancellationToken cancellationToken)
    {
        ConnectAttempts++;
        if (_handlers.TryDequeue(out var handler))
        {
            return handler(options, cancellationToken);
        }

        throw new InvalidOperationException("No queued handler available in RecordingClamAvConnectionFactory.");
    }
}
