using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Network or IPC transport used to contact <c>clamd</c>.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<ClamAvTransportMode>))]
public enum ClamAvTransportMode
{
    /// <summary>Plain TCP connection (default port 3310). Use only on trusted private networks.</summary>
    Tcp = 0,

    /// <summary>TCP connection wrapped in TLS (<see cref="System.Net.Security.SslStream"/>) for TLS/mTLS proxies.</summary>
    Tls = 1,

    /// <summary>Local Unix domain socket (<c>LocalSocket</c>, for example <c>/run/clamav/clamd.ctl</c>).</summary>
    UnixDomainSocket = 2,
}
