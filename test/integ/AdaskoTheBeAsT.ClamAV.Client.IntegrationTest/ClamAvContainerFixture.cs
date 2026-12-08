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
    public const string DaemonDatabaseDirectory = "/var/lib/clamav";
    public const string CustomMarkerOneSignature = "Test.Custom.MarkerOne";
    public const string CustomMarkerTwoSignature = "Test.Custom.MarkerTwo";
    public const string EicarSignature = "Test.Eicar.Standard";

    private const int ClamAvPort = 3310;
    private const string SeedDatabasePath = "/etc/clamav/seed-custom.hdb";

    private const UnixFileMode UnixDirectoryReadMode =
        UnixFileMode.UserRead
        | UnixFileMode.UserWrite
        | UnixFileMode.UserExecute
        | UnixFileMode.GroupRead
        | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead
        | UnixFileMode.OtherExecute;

    private const UnixFileMode UnixFileReadMode =
        UnixFileMode.UserRead
        | UnixFileMode.UserWrite
        | UnixFileMode.GroupRead
        | UnixFileMode.OtherRead;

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

    public static void EnsureUnixDirectoryPermissions(string directoryPath)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        File.SetUnixFileMode(directoryPath, UnixDirectoryReadMode);
    }

    public static void EnsureUnixFilePermissions(string filePath)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        File.SetUnixFileMode(filePath, UnixFileReadMode);
    }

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
        Directory.CreateDirectory(HostStagingDirectory);
        EnsureUnixDirectoryPermissions(HostRootDirectory);
        EnsureUnixDirectoryPermissions(HostStagingDirectory);

        var ct = TestContext.Current.CancellationToken;
        var hdbBytes = Encoding.ASCII.GetBytes(BuildCustomHdbDatabase());

        var image = Environment.GetEnvironmentVariable("CLAMAV_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(image))
        {
            image = "clamav/clamav:1.4";
        }

        // Mount an empty tmpfs at /var/lib/clamav to shadow the image's default CVD databases without touching
        // the host filesystem (so /init's "chown -R clamav:clamav /var/lib/clamav" cannot mutate host runner
        // permissions on Linux CI), then copy our deterministic custom.hdb into the tmpfs and exec clamd.
        _container = new ContainerBuilder(image)
            .WithCommand(
                "/bin/sh",
                "-eu",
                "-c",
                $"cp '{SeedDatabasePath}' '{DaemonDatabaseDirectory}/custom.hdb' && chown clamav:clamav '{DaemonDatabaseDirectory}/custom.hdb' && exec clamd --foreground")
            .WithEnvironment("CLAMD_CONF_StreamMaxLength", "1M")
            .WithPortBinding(ClamAvPort, assignRandomHostPort: true)
            .WithTmpfsMount(DaemonDatabaseDirectory)
            .WithResourceMapping(
                hdbBytes,
                FilePath.Of(SeedDatabasePath),
                fileMode: Unix.FileMode644)
            .WithBindMount(HostStagingDirectory, DaemonStagingDirectory, AccessMode.ReadOnly)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilInternalTcpPortIsAvailable(ClamAvPort))
            .Build();

        await _container.StartAsync(ct);

        Host = _container.Hostname;
        Port = _container.GetMappedPublicPort(ClamAvPort);

        await WaitForClamdPingAsync();
        IsEnabled = true;
    }

    public async Task StageSignatureDatabaseFileAsync(
        string fileName,
        string hdbContent,
        CancellationToken cancellationToken = default)
    {
        if (_container is null)
        {
            throw new InvalidOperationException("ClamAV container has not been initialized.");
        }

        // CopyAsync writes into the container rootfs outside the /var/lib/clamav tmpfs mount;
        // promote the file into the tmpfs via ExecAsync so it is visible to clamd and renamed atomically.
        var stagedPath = $"/tmp/{fileName}.tmp";
        var tempPath = $"{DaemonDatabaseDirectory}/{fileName}.tmp";
        var finalPath = $"{DaemonDatabaseDirectory}/{fileName}";
        var bytes = Encoding.ASCII.GetBytes(hdbContent);

        await _container.CopyAsync(bytes, stagedPath, fileMode: Unix.FileMode644, ct: cancellationToken);

        string[] promoteCommand =
        [
            "/bin/sh",
            "-eu",
            "-c",
            "cp \"$1\" \"$2\" && chown clamav:clamav \"$2\" && mv -f \"$2\" \"$3\" && rm -f \"$1\"",
            "--",
            stagedPath,
            tempPath,
            finalPath,
        ];

        var execResult = await _container.ExecAsync(promoteCommand, cancellationToken);

        if (execResult.ExitCode != 0)
        {
            var message = string.Create(
                CultureInfo.InvariantCulture,
                $"Failed to stage signature file '{finalPath}' inside ClamAV container (exit {execResult.ExitCode}): {execResult.Stderr}");
            throw new InvalidOperationException(message);
        }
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
