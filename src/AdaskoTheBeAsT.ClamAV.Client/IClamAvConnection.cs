using System;
using System.IO;

namespace AdaskoTheBeAsT.ClamAV.Client;

internal interface IClamAvConnection : IAsyncDisposable
{
    Stream Stream { get; }
}
