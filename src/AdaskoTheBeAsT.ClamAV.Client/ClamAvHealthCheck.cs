using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// <see cref="IHealthCheck"/> implementation probing <c>clamd</c> via <see cref="IClamAvClient.CheckHealthAsync"/>.
/// </summary>
public sealed class ClamAvHealthCheck : IHealthCheck
{
    private readonly IClamAvClient _client;

    public ClamAvHealthCheck(IClamAvClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
    }

    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        var status = await _client.CheckHealthAsync(cancellationToken).ConfigureAwait(false);
        var data = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["latencyMs"] = Math.Round(status.Latency.TotalMilliseconds, 2),
        };

        if (status.Version is not null)
        {
            if (!string.IsNullOrEmpty(status.Version.EngineVersion))
            {
                data["engineVersion"] = status.Version.EngineVersion;
            }

            if (!string.IsNullOrEmpty(status.Version.SignatureDatabaseVersion))
            {
                data["signatureDatabaseVersion"] = status.Version.SignatureDatabaseVersion;
            }
        }

        if (status.IsHealthy)
        {
            return HealthCheckResult.Healthy("ClamAV daemon responded to PING.", data);
        }

        return HealthCheckResult.Unhealthy(
            status.ErrorMessage ?? "ClamAV daemon did not respond to PING.",
            data: data);
    }
}
