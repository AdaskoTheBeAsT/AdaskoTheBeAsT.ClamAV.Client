using System;
using System.Diagnostics.CodeAnalysis;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.ClamAV.Client;

internal sealed class ClamAvConnectionFactory : IClamAvConnectionFactory
{
    public static ClamAvConnectionFactory Instance { get; } = new();

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership of the returned IClamAvConnection transfers to the caller.")]
    public Task<IClamAvConnection> ConnectAsync(
        ClamAvClientOptions options,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.TransportMode switch
        {
            ClamAvTransportMode.Tcp => ConnectTcpAsync(options, cancellationToken),
            ClamAvTransportMode.Tls => ConnectTlsAsync(options, cancellationToken),
            ClamAvTransportMode.UnixDomainSocket => ConnectUnixSocketAsync(options, cancellationToken),
            _ => throw new ArgumentOutOfRangeException(
                nameof(options),
                options.TransportMode,
                "Unsupported ClamAV transport mode."),
        };
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership transfers to ClamAvConnection and is disposed on exception.")]
    private static async Task<IClamAvConnection> ConnectTcpAsync(
        ClamAvClientOptions options,
        CancellationToken cancellationToken)
    {
#pragma warning disable IDISP001 // Ownership transfers to ClamAvConnection on success; disposed on failure.
        var client = new TcpClient
        {
            NoDelay = true,
        };
#pragma warning restore IDISP001
        try
        {
            await client.ConnectAsync(options.Host.Trim(), options.Port, cancellationToken).ConfigureAwait(false);
            var stream = client.GetStream();
            return new ClamAvConnection(stream, client);
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership transfers to ClamAvConnection and is disposed on exception.")]
    private static async Task<IClamAvConnection> ConnectTlsAsync(
        ClamAvClientOptions options,
        CancellationToken cancellationToken)
    {
#pragma warning disable IDISP001 // Ownership transfers to ClamAvConnection on success; disposed on failure.
        var client = new TcpClient
        {
            NoDelay = true,
        };
        SslStream? sslStream = null;
#pragma warning restore IDISP001
        try
        {
            var host = options.Host.Trim();
            await client.ConnectAsync(host, options.Port, cancellationToken).ConfigureAwait(false);

#pragma warning disable IDISP001 // Ownership transfers to SslStream/ClamAvConnection on success; disposed via sslStream/client on failure.
            var networkStream = client.GetStream();
            sslStream = new SslStream(
                networkStream,
                leaveInnerStreamOpen: false,
                userCertificateValidationCallback: options.Tls.RemoteCertificateValidationCallback);
#pragma warning restore IDISP001

            var targetHost = string.IsNullOrWhiteSpace(options.Tls.TargetHost)
                ? host
                : options.Tls.TargetHost.Trim();

            var authOptions = new SslClientAuthenticationOptions
            {
                TargetHost = targetHost,
                EnabledSslProtocols = options.Tls.EnabledSslProtocols,
                CertificateRevocationCheckMode = options.Tls.CheckCertificateRevocation
                    ? X509RevocationMode.Online
                    : X509RevocationMode.NoCheck,
            };

            if (options.Tls.ClientCertificate is not null)
            {
                authOptions.ClientCertificates = [options.Tls.ClientCertificate];
            }

            await sslStream.AuthenticateAsClientAsync(authOptions, cancellationToken).ConfigureAwait(false);
            return new ClamAvConnection(sslStream, client);
        }
        catch
        {
            if (sslStream is not null)
            {
                await sslStream.DisposeAsync().ConfigureAwait(false);
            }

            client.Dispose();
            throw;
        }
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership transfers to ClamAvConnection and is disposed on exception.")]
    private static async Task<IClamAvConnection> ConnectUnixSocketAsync(
        ClamAvClientOptions options,
        CancellationToken cancellationToken)
    {
        var socketPath = options.UnixSocketPath!.Trim();
#pragma warning disable IDISP001 // Ownership transfers to NetworkStream and ClamAvConnection on success.
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
#pragma warning restore IDISP001
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), cancellationToken)
                .ConfigureAwait(false);
            var stream = new NetworkStream(socket, ownsSocket: true);
            return new ClamAvConnection(stream);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
