#pragma warning disable SCS0018, SEC0116 // Test server manages isolated temporary Unix socket files under Path.GetTempPath().

using System;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.ClamAV.Client.Test.Helpers;

internal sealed class LoopbackClamAvServer : IAsyncDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private readonly Func<string, byte[], string> _handler;
    private readonly TcpListener? _tcpListener;
    private readonly Socket? _unixListener;
    private readonly X509Certificate2? _serverCertificate;
    private readonly bool _requireClientCertificate;
    private readonly Task _acceptLoop;

    private LoopbackClamAvServer(
        TcpListener? tcpListener,
        Socket? unixListener,
        string? unixSocketPath,
        X509Certificate2? serverCertificate,
        bool requireClientCertificate,
        Func<string, byte[], string> handler)
    {
        _tcpListener = tcpListener;
        _unixListener = unixListener;
        UnixSocketPath = unixSocketPath;
        _serverCertificate = serverCertificate;
        _requireClientCertificate = requireClientCertificate;
        _handler = handler;
        Port = tcpListener is not null ? ((IPEndPoint)tcpListener.LocalEndpoint).Port : 0;
        _acceptLoop = Task.Run(AcceptLoopAsync, _cts.Token);
    }

    public int Port { get; }

    public string? UnixSocketPath { get; }

    public string? LastClientCertificateSubject { get; private set; }

    public static LoopbackClamAvServer StartTcp(Func<string, byte[], string> handler)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return new LoopbackClamAvServer(
            tcpListener: listener,
            unixListener: null,
            unixSocketPath: null,
            serverCertificate: null,
            requireClientCertificate: false,
            handler: handler);
    }

    public static LoopbackClamAvServer StartTls(
        X509Certificate2 serverCertificate,
        bool requireClientCertificate,
        Func<string, byte[], string> handler)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return new LoopbackClamAvServer(
            tcpListener: listener,
            unixListener: null,
            unixSocketPath: null,
            serverCertificate: serverCertificate,
            requireClientCertificate: requireClientCertificate,
            handler: handler);
    }

    public static LoopbackClamAvServer StartUnixSocket(
        string socketPath,
        Func<string, byte[], string> handler)
    {
        if (File.Exists(socketPath))
        {
            File.Delete(socketPath);
        }

#pragma warning disable IDISP001 // Owned and disposed by LoopbackClamAvServer.
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
#pragma warning restore IDISP001
        socket.Bind(new UnixDomainSocketEndPoint(socketPath));
        socket.Listen(8);
        return new LoopbackClamAvServer(
            tcpListener: null,
            unixListener: socket,
            unixSocketPath: socketPath,
            serverCertificate: null,
            requireClientCertificate: false,
            handler: handler);
    }

    public static X509Certificate2 CreateSelfSignedCertificate(string subjectName)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={subjectName}",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName(subjectName);
        sanBuilder.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(sanBuilder.Build());

        using var ephemeral = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddHours(1));

        // Re-import via PKCS#12 so Windows SChannel can access the private key reliably.
        var pfx = ephemeral.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, password: null);
    }

    [SuppressMessage(
        "Usage",
        "VSTHRD003:Avoid awaiting foreign Tasks",
        Justification = "Accept loop runs on background thread pool and is canceled immediately before awaiting.")]
    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync();
        _tcpListener?.Stop();
        _unixListener?.Dispose();

        try
        {
            await _acceptLoop;
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
        {
            _ = ex;
        }

        _cts.Dispose();

        if (!string.IsNullOrEmpty(UnixSocketPath)
            && File.Exists(UnixSocketPath))
        {
            File.Delete(UnixSocketPath);
        }
    }

    private static async Task<string> ReadNullTerminatedCommandAsync(
        Stream stream,
        CancellationToken ct)
    {
        await using var ms = new MemoryStream();
        var singleByte = new byte[1];
        while (true)
        {
            var read = await stream.ReadAsync(singleByte, ct);
            if (read == 0)
            {
                break;
            }

            if (singleByte[0] == 0)
            {
                break;
            }

            ms.WriteByte(singleByte[0]);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static async Task<byte[]> ReadInstreamPayloadAsync(
        Stream stream,
        CancellationToken ct)
    {
        await using var payload = new MemoryStream();
        var header = new byte[4];
        while (true)
        {
            await ReadExactAsync(stream, header, ct);
            var chunkLength = BinaryPrimitives.ReadInt32BigEndian(header);
            if (chunkLength == 0)
            {
                return payload.ToArray();
            }

            var chunk = new byte[chunkLength];
            await ReadExactAsync(stream, chunk, ct);
            await payload.WriteAsync(chunk, ct);
        }
    }

    private static async Task ReadExactAsync(
        Stream stream,
        byte[] buffer,
        CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct);
            if (read == 0)
            {
                throw new EndOfStreamException();
            }

            offset += read;
        }
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            if (_tcpListener is not null)
            {
                using var client = await _tcpListener.AcceptTcpClientAsync(_cts.Token);
                await HandleTcpClientAsync(client, _cts.Token);
            }
            else if (_unixListener is not null)
            {
                using var accepted = await _unixListener.AcceptAsync(_cts.Token);
                await using var stream = new NetworkStream(accepted, ownsSocket: false);
                await HandleStreamAsync(stream, _cts.Token);
            }
        }
    }

    private async Task HandleTcpClientAsync(
        TcpClient client,
        CancellationToken ct)
    {
        await using var networkStream = client.GetStream();
        if (_serverCertificate is null)
        {
            await HandleStreamAsync(networkStream, ct);
            return;
        }

        await using var sslStream = new SslStream(
            networkStream,
            leaveInnerStreamOpen: true,
            userCertificateValidationCallback: (
                _,
                cert,
                _,
                _) =>
            {
                if (cert is not null)
                {
                    LastClientCertificateSubject = cert.Subject;
                }

                return !_requireClientCertificate || cert is not null;
            });

        var options = new SslServerAuthenticationOptions
        {
            ServerCertificate = _serverCertificate,
            ClientCertificateRequired = _requireClientCertificate,
            EnabledSslProtocols = SslProtocols.None,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        };

        await sslStream.AuthenticateAsServerAsync(options, ct);
        await HandleStreamAsync(sslStream, ct);
    }

    private async Task HandleStreamAsync(
        Stream stream,
        CancellationToken ct)
    {
        var command = await ReadNullTerminatedCommandAsync(stream, ct);
        var payload = string.Equals(command, "zINSTREAM", StringComparison.Ordinal)
            ? await ReadInstreamPayloadAsync(stream, ct)
            : [];

        var reply = _handler(command, payload);
        var replyBytes = Encoding.UTF8.GetBytes(reply + "\0");
        await stream.WriteAsync(replyBytes, ct);
        await stream.FlushAsync(ct);
    }
}
