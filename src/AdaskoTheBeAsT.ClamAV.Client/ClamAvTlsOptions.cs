using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// TLS settings used when <see cref="ClamAvClientOptions.TransportMode"/> is <see cref="ClamAvTransportMode.Tls"/>.
/// </summary>
public sealed class ClamAvTlsOptions
{
    /// <summary>
    /// Expected TLS server name (SNI / certificate CN/SAN). Defaults to <see cref="ClamAvClientOptions.Host"/> when omitted.
    /// </summary>
    public string? TargetHost { get; set; }

    /// <summary>Optional client certificate for mutual TLS (mTLS).</summary>
    public X509Certificate2? ClientCertificate { get; set; }

    /// <summary>
    /// Whether to perform X.509 certificate revocation checks. Defaults to <see langword="true"/>.
    /// </summary>
    public bool CheckCertificateRevocation { get; set; } = true;

    /// <summary>
    /// Allowed TLS protocol versions. Defaults to <see cref="SslProtocols.None"/> to let the OS select modern TLS defaults.
    /// </summary>
    public SslProtocols EnabledSslProtocols { get; set; } = SslProtocols.None;

    /// <summary>
    /// Optional custom server certificate validation callback (for example, private CA pinning or tests).
    /// </summary>
    public RemoteCertificateValidationCallback? RemoteCertificateValidationCallback { get; set; }

    internal ClamAvTlsOptions Clone() =>
        new()
        {
            TargetHost = TargetHost,
            ClientCertificate = ClientCertificate,
            CheckCertificateRevocation = CheckCertificateRevocation,
            EnabledSslProtocols = EnabledSslProtocols,
            RemoteCertificateValidationCallback = RemoteCertificateValidationCallback,
        };
}
