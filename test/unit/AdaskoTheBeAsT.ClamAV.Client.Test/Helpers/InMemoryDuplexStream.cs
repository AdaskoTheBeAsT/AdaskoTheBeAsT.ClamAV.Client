using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.ClamAV.Client.Test.Helpers;

internal sealed class InMemoryDuplexStream : Stream
{
    private readonly MemoryStream _written = new();
    private readonly ReadOnlyMemory<byte> _responseBytes;
    private readonly int _failWriteAfterBytes;
    private readonly Exception? _writeException;
    private readonly Action? _onWriteComplete;
    private int _readOffset;
    private bool _writeCallbackInvoked;

    public InMemoryDuplexStream(
        byte[] responseBytes,
        int failWriteAfterBytes = -1,
        Exception? writeException = null,
        Action? onWriteComplete = null)
    {
        _responseBytes = responseBytes;
        _failWriteAfterBytes = failWriteAfterBytes;
        _writeException = writeException;
        _onWriteComplete = onWriteComplete;
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => _responseBytes.Length;

    public override long Position
    {
        get => _readOffset;
        set => throw new NotSupportedException();
    }

    public byte[] GetWrittenBytes() => _written.ToArray();

    public override void Flush()
    {
        InvokeWriteCallbackOnce();
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        InvokeWriteCallbackOnce();
        return Task.CompletedTask;
    }

    public override int Read(
        byte[] buffer,
        int offset,
        int count)
    {
        var remaining = _responseBytes.Length - _readOffset;
        if (remaining <= 0)
        {
            return 0;
        }

        var toCopy = Math.Min(remaining, count);
        _responseBytes.Span.Slice(_readOffset, toCopy).CopyTo(buffer.AsSpan(offset, toCopy));
        _readOffset += toCopy;
        return toCopy;
    }

    public override ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var remaining = _responseBytes.Length - _readOffset;
        if (remaining <= 0)
        {
            return ValueTask.FromResult(0);
        }

        var toCopy = Math.Min(remaining, buffer.Length);
        _responseBytes.Span.Slice(_readOffset, toCopy).CopyTo(buffer.Span[..toCopy]);
        _readOffset += toCopy;
        return ValueTask.FromResult(toCopy);
    }

    public override void Write(
        byte[] buffer,
        int offset,
        int count)
    {
        WriteInternal(buffer.AsSpan(offset, count));
    }

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        WriteInternal(buffer.Span);
        return ValueTask.CompletedTask;
    }

    public override long Seek(
        long offset,
        SeekOrigin origin) =>
        throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _written.Dispose();
        }

        base.Dispose(disposing);
    }

    private void WriteInternal(ReadOnlySpan<byte> data)
    {
        if (_failWriteAfterBytes >= 0
            && _written.Length + data.Length > _failWriteAfterBytes)
        {
            throw _writeException ?? new IOException("Simulated daemon write reset.");
        }

        _written.Write(data);
    }

    private void InvokeWriteCallbackOnce()
    {
        if (_writeCallbackInvoked)
        {
            return;
        }

        _writeCallbackInvoked = true;
        _onWriteComplete?.Invoke();
    }
}
