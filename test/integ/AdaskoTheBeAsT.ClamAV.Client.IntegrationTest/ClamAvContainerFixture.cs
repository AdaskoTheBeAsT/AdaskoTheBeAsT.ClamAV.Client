#pragma warning disable SCS0018, SEC0116 // Integration test fixture manages isolated temp staging and database directories under Path.GetTempPath().

using System;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Configurations;
using DotNet.Testcontainers.Containers;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.IntegrationTest;

public sealed class ClamAvContainerFixture : IAsyncLifetime
{
    public const string EnableEnvVar = "CLAMAV_RUN_CONTAINER_TESTS";
    public const string DaemonStagingDirectory = "/mnt/staging";
    public const string CustomMarkerOneSignature = "Test.Custom.MarkerOne";
    public const string CustomMarkerTwoSignature = "Test.Custom.MarkerTwo";
    public const string EicarSignature = "Test.Eicar.Standard";

    private const int ClamAvPort = 3310;

    private IContainer? _container;

    public static byte[] MarkerOnePayload { get; } =
        Encoding.UTF8.GetBytes("ADASKO-CLAMAV-CLIENT-INTEGRATION-MARKER-ONE-0001");

    public static byte[] MarkerTwoPayload { get; } =
        Encoding.UTF8.GetBytes("ADASKO-CLAMAV-CLIENT-INTEGRATION-MARKER-TWO-0002");

    // Standard EICAR 68-byte payload encoded in Base64 so host AV scanners do not quarantine source files.
    public static byte[] EicarPayload { get; } =
        Convert.FromBase64String(
            "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=");

    public bool IsEnabled { get; private set; }

    public string SkipReason { get; private set; } = string.Empty;

    public string Host { get; private set; } = "127.0.0.1";

    public int Port { get; private set; }

    public string HostRootDirectory { get; private set; } = string.Empty;

    public string HostStagingDirectory { get; private set; } = string.Empty;

    public string HostDatabaseDirectory { get; private set; } = string.Empty;

    [SuppressMessage(
        "Security",
        "CA5351:Do Not Use Broken Cryptographic Algorithms",
        Justification = "ClamAV .hdb signature format specifically requires MD5 file hashes.")]
    [SuppressMessage(
        "Security",
        "SCS0006:Weak hashing function",
        Justification = "ClamAV .hdb signature format specifically requires MD5 file hashes.")]
    [SuppressMessage(
        "Security",
        "SEC0106:Weak Hash Algorithm",
        Justification = "ClamAV .hdb signature format specifically requires MD5 file hashes.")]
    public static string BuildHdbEntry(
        byte[] payload,
        string signatureName)
    {
        var hash = Convert.ToHexStringLower(MD5.HashData(payload));
        return string.Create(CultureInfo.InvariantCulture, $"{hash}:{payload.Length}:{signatureName}");
    }

    public ClamAvClient CreateClient(
        bool enableLocalMount = false,
        bool useContScan = false,
        bool includeVersionInResults = false,
        long maximumFileBytes = ClamAvClientOptions.DefaultMaximumFileBytes)
    {
        var options = new ClamAvClientOptions
        {
            TransportMode = ClamAvTransportMode.Tcp,
            Host = Host,
            Port = Port,
            MaximumFileBytes = maximumFileBytes,
            IncludeVersionInResults = includeVersionInResults,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            ScanTimeout = TimeSpan.FromSeconds(60),
            CommandTimeout = TimeSpan.FromSeconds(15),
            LocalMount = new ClamAvLocalMountOptions
            {
                Enabled = enableLocalMount,
                LocalRootDirectory = enableLocalMount ? HostStagingDirectory : null,
                DaemonRootDirectory = enableLocalMount ? DaemonStagingDirectory : null,
                UseContScan = useContScan,
            },
        };

        return new ClamAvClient(options);
    }

    public async ValueTask InitializeAsync()
    {
        var optIn = Environment.GetEnvironmentVariable(EnableEnvVar);
        if (!string.Equals(optIn, "true", StringComparison.OrdinalIgnoreCase))
        {
            IsEnabled = false;
            SkipReason = $"Set {EnableEnvVar}=true to run live ClamAV Testcontainers integration tests.";
            return;
        }

        HostRootDirectory = Path.Combine(Path.GetTempPath(), "clamav-integ-" + Guid.NewGuid().ToString("N"));
        HostStagingDirectory = Path.Combine(HostRootDirectory, "staging");
        HostDatabaseDirectory = Path.Combine(HostRootDirectory, "db");
        Directory.CreateDirectory(HostStagingDirectory);
        Directory.CreateDirectory(HostDatabaseDirectory);

        var ct = TestContext.Current.CancellationToken;
        var hdbContent = BuildCustomHdbDatabase();
        await File.WriteAllTextAsync(Path.Combine(HostDatabaseDirectory, "custom.hdb"), hdbContent, Encoding.ASCII, ct);

        var image = Environment.GetEnvironmentVariable("CLAMAV_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(image))
        {
            image = "clamav/clamav:1.4";
        }

        // Passing "--foreground" invokes clamd directly via /init without running freshclam downloads,
        // loading our deterministic custom.hdb in ~1-2 seconds completely offline.
        _container = new ContainerBuilder(image)
            .WithCommand("--foreground")
            .WithEnvironment("CLAMD_CONF_StreamMaxLength", "1M")
            .WithPortBinding(ClamAvPort, assignRandomHostPort: true)
            .WithBindMount(HostDatabaseDirectory, "/var/lib/clamav", AccessMode.ReadWrite)
            .WithBindMount(HostStagingDirectory, DaemonStagingDirectory, AccessMode.ReadOnly)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilInternalTcpPortIsAvailable(ClamAvPort))
            .Build();

        await _container.StartAsync(ct);

        Host = _container.Hostname;
        Port = _container.GetMappedPublicPort(ClamAvPort);

        await WaitForClamdPingAsync();
        IsEnabled = true;
    }

    public async ValueTask DisposeAsync()
    {
        if (_container is not null)
        {
            await _container.DisposeAsync();
        }

        if (!string.IsNullOrEmpty(HostRootDirectory)
            && Directory.Exists(HostRootDirectory))
        {
            Directory.Delete(HostRootDirectory, recursive: true);
        }
    }

    private static string BuildCustomHdbDatabase() =>
        string.Join(
            '\n',
            BuildHdbEntry(MarkerOnePayload, CustomMarkerOneSignature),
            BuildHdbEntry(MarkerTwoPayload, CustomMarkerTwoSignature),
            BuildHdbEntry(EicarPayload, EicarSignature))
        + "\n";

    private async Task WaitForClamdPingAsync()
    {
        using var client = CreateClient();
        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        while (!timeoutCts.IsCancellationRequested)
        {
            try
            {
                if (await client.PingAsync(timeoutCts.Token))
                {
                    return;
                }
            }
            catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
            {
                break;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(250), timeoutCts.Token);
        }

        throw new TimeoutException("ClamAV container started but did not respond to zPING within 60 seconds.");
    }
}
