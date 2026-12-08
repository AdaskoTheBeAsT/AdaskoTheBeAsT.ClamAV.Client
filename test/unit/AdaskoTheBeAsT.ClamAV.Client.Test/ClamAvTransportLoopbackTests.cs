using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using AdaskoTheBeAsT.ClamAV.Client.Test.Helpers;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.Test;

public sealed class ClamAvTransportLoopbackTests
{
    [Fact]
    public async Task TcpTransportSupportsPingVersionAndZInstreamEndToEndAsync()
    {
        await using var server = LoopbackClamAvServer.StartTcp((
            command,
            payload) => command switch
        {
            "zPING" => "PONG",
            "zVERSION" => "ClamAV 1.4.2/27541/Thu Feb 20 08:15:30 2025",
            "zINSTREAM" => Encoding.UTF8.GetString(payload).Contains("EICAR", StringComparison.Ordinal)
                ? "stream: Win.Test.EICAR_HDB-1 FOUND"
                : "stream: OK",
            _ => "UNKNOWN COMMAND",
        });

        using var client = new ClamAvClient(
            new ClamAvClientOptions
            {
                TransportMode = ClamAvTransportMode.Tcp,
                Host = "127.0.0.1",
                Port = server.Port,
                IncludeVersionInResults = true,
            });

        var ct = TestContext.Current.CancellationToken;
        (await client.PingAsync(ct)).Should().BeTrue();

        var clean = await client.ScanBytesAsync("benign payload"u8.ToArray(), ct);
        clean.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        clean.EngineVersion.Should().Be("1.4.2");

        var infected = await client.ScanBytesAsync("EICAR test marker"u8.ToArray(), ct);
        infected.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        infected.PrimarySignatureName.Should().Be("Win.Test.EICAR_HDB-1");
    }

    [Fact]
    public async Task TlsAndMutualTlsTransportWorkEndToEndAsync()
    {
        using var serverCert = LoopbackClamAvServer.CreateSelfSignedCertificate("localhost");
        using var clientCert = LoopbackClamAvServer.CreateSelfSignedCertificate("clamav-client");

        await using var server = LoopbackClamAvServer.StartTls(
            serverCert,
            requireClientCertificate: true,
            (
                command,
                _) => command switch
            {
                "zPING" => "PONG",
                "zINSTREAM" => "stream: OK",
                _ => "UNKNOWN COMMAND",
            });

        using var client = new ClamAvClient(
            new ClamAvClientOptions
            {
                TransportMode = ClamAvTransportMode.Tls,
                Host = "127.0.0.1",
                Port = server.Port,
                Tls = new ClamAvTlsOptions
                {
                    TargetHost = "localhost",
                    ClientCertificate = clientCert,
                    CheckCertificateRevocation = false,
                    RemoteCertificateValidationCallback = (
                            _,
                            cert,
                            _,
                            _) =>
                        cert is not null
                        && string.Equals(
                            cert.GetCertHashString(),
                            serverCert.GetCertHashString(),
                            StringComparison.Ordinal),
                },
            });

        var ct = TestContext.Current.CancellationToken;
        (await client.PingAsync(ct)).Should().BeTrue();
        var scan = await client.ScanBytesAsync("tls payload"u8.ToArray(), ct);

        scan.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        scan.TransportMode.Should().Be(ClamAvTransportMode.Tls);
        server.LastClientCertificateSubject.Should().Contain("clamav-client");
    }

    [Fact]
    public async Task UnixDomainSocketTransportSupportsPingAndZInstreamEndToEndAsync()
    {
        var socketPath = Path.Combine(Path.GetTempPath(), $"clamav-{Guid.NewGuid():N}.sock");

        await using var server = LoopbackClamAvServer.StartUnixSocket(
            socketPath,
            (
                command,
                _) => command switch
            {
                "zPING" => "PONG",
                "zINSTREAM" => "stream: OK",
                _ => "UNKNOWN COMMAND",
            });

        using var client = new ClamAvClient(
            new ClamAvClientOptions
            {
                TransportMode = ClamAvTransportMode.UnixDomainSocket,
                UnixSocketPath = socketPath,
            });

        var ct = TestContext.Current.CancellationToken;
        (await client.PingAsync(ct)).Should().BeTrue();

        var result = await client.ScanBytesAsync("uds payload"u8.ToArray(), ct);
        result.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        result.TransportMode.Should().Be(ClamAvTransportMode.UnixDomainSocket);
    }
}
