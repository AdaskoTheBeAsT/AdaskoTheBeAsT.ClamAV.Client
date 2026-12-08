using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.ClamAV.Client;

internal sealed class ClamAvConnection : IClamAvConnection
{
    private readonly IDisposable? _owner;

    public ClamAvConnection(
        Stream stream,
        IDisposable? owner = null)
    {
        Stream = stream;
        _owner = owner;
    }

    public Stream Stream { get; }

    [SuppressMessage(
        "IDisposableAnalyzers.Correctness",
        "IDISP007:Don't dispose injected",
        Justification =
            "ClamAvConnection explicitly takes ownership of the underlying transport stream and socket/client.")]
    public async ValueTask DisposeAsync()
    {
        await Stream.DisposeAsync().ConfigureAwait(false);
        _owner?.Dispose();
    }
}
