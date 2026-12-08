using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.ClamAV.Client;

internal interface IClamAvConnectionFactory
{
    Task<IClamAvConnection> ConnectAsync(
        ClamAvClientOptions options,
        CancellationToken cancellationToken);
}
