#pragma warning disable SCS0018, SEC0116 // Integration tests write isolated test artifacts into the fixture's staging temp directory.

using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.IntegrationTest;

[Collection(ClamAvContainerCollection.Name)]
public sealed class ClamAvContainerIntegrationTests(ClamAvContainerFixture fixture)
{
    [Fact]
    public async Task OperationalCommandsAndHealthCheckSucceedAgainstRealClamdAsync()
    {
        Assert.SkipUnless(fixture.IsEnabled, fixture.SkipReason);

        using var client = fixture.CreateClient();
        var ct = TestContext.Current.CancellationToken;

        var pong = await client.PingAsync(ct);
        var version = await client.GetVersionAsync(forceRefresh: true, ct);
        var stats = await client.GetStatsAsync(ct);
        var health = await client.CheckHealthAsync(ct);
        var aspNetHealth = await new ClamAvHealthCheck(client).CheckHealthAsync(new HealthCheckContext(), ct);

        pong.Should().BeTrue();
        version.RawVersion.Should().StartWith("ClamAV ");
        version.EngineVersion.Should().NotBeNullOrWhiteSpace();
        stats.Should().Contain("POOLS:");
        health.IsHealthy.Should().BeTrue();
        health.Version.Should().NotBeNull();
        aspNetHealth.Status.Should().Be(HealthStatus.Healthy);
    }

    [Fact]
    public async Task ZInstreamBytesAndStreamDetectCleanEicarCustomMarkerAndDaemonSizeLimitAgainstRealClamdAsync()
    {
        Assert.SkipUnless(fixture.IsEnabled, fixture.SkipReason);

        using var client = fixture.CreateClient(
            includeVersionInResults: true,
            maximumFileBytes: 4L * 1024 * 1024);
        var ct = TestContext.Current.CancellationToken;

        var clean = await client.ScanBytesAsync("benign integration payload"u8.ToArray(), ct);
        clean.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        clean.FailureCode.Should().Be(ClamAvFailureCode.None);
        clean.Findings.Should().BeEmpty();
        clean.EngineVersion.Should().NotBeNullOrWhiteSpace();

        var eicar = await client.ScanBytesAsync(ClamAvContainerFixture.EicarPayload, ct);
        eicar.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        eicar.Findings.Should().ContainSingle();
        eicar.PrimarySignatureName.Should().Contain(ClamAvContainerFixture.EicarSignature);

        await using var markerStream = new MemoryStream(ClamAvContainerFixture.MarkerOnePayload);
        var marker = await client.ScanStreamAsync(
            markerStream,
            expectedLength: ClamAvContainerFixture.MarkerOnePayload.Length,
            ct);
        marker.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        marker.PrimarySignatureName.Should().Contain(ClamAvContainerFixture.CustomMarkerOneSignature);

        // Exceed clamd's StreamMaxLength=1M while staying below client MaximumFileBytes=4M
        // to verify real TCP early daemon size-limit error handling.
        var oversizedPayload = new byte[(2 * 1024 * 1024) + 1024];
        var oversized = await client.ScanBytesAsync(oversizedPayload, ct);
        oversized.Verdict.Should()
            .Be(
                ClamAvScanVerdict.Incomplete,
                $"FailureCode={oversized.FailureCode}, Error={oversized.ErrorMessage}, Raw={oversized.RawResponse}");
        oversized.FailureCode.Should().Be(ClamAvFailureCode.PayloadTooLarge);
    }

    [Fact]
    public async Task LocalReadOnlyMountZScanAndZContScanWorkAgainstRealClamdAsync()
    {
        Assert.SkipUnless(fixture.IsEnabled, fixture.SkipReason);

        var ct = TestContext.Current.CancellationToken;
        var cleanName = $"clean-{Guid.NewGuid():N}.txt";
        var markerName = $"marker-{Guid.NewGuid():N}.bin";
        var archiveName = $"archive-{Guid.NewGuid():N}.zip";
        var outsideName = $"outside-{Guid.NewGuid():N}.txt";

        var cleanPath = Path.Combine(fixture.HostStagingDirectory, cleanName);
        var markerPath = Path.Combine(fixture.HostStagingDirectory, markerName);
        var archivePath = Path.Combine(fixture.HostStagingDirectory, archiveName);
        var outsidePath = Path.Combine(fixture.HostRootDirectory, outsideName);

        await File.WriteAllTextAsync(cleanPath, "safe mounted file", ct);
        await File.WriteAllBytesAsync(markerPath, ClamAvContainerFixture.MarkerOnePayload, ct);
        await File.WriteAllTextAsync(outsidePath, "outside staging root", ct);

        await using (var archiveStream = File.Create(archivePath))
        await using (var zip = new ZipArchive(archiveStream, ZipArchiveMode.Create))
        {
            var entry1 = zip.CreateEntry("one.bin");
            await using (var s1 = await entry1.OpenAsync(ct))
            {
                await s1.WriteAsync(ClamAvContainerFixture.MarkerOnePayload, ct);
            }

            var entry2 = zip.CreateEntry("two.bin");
            await using (var s2 = await entry2.OpenAsync(ct))
            {
                await s2.WriteAsync(ClamAvContainerFixture.MarkerTwoPayload, ct);
            }
        }

        ClamAvContainerFixture.EnsureUnixFilePermissions(cleanPath);
        ClamAvContainerFixture.EnsureUnixFilePermissions(markerPath);
        ClamAvContainerFixture.EnsureUnixFilePermissions(archivePath);

        using var scanClient = fixture.CreateClient(enableLocalMount: true, useContScan: false);
        var cleanResult = await scanClient.ScanLocalFileAsync(cleanName, expectedLength: 17, ct);
        cleanResult.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        cleanResult.ScanMode.Should().Be(ClamAvScanMode.LocalMountScan);

        var infectedResult = await scanClient.ScanLocalFileAsync(
            markerName,
            expectedLength: ClamAvContainerFixture.MarkerOnePayload.Length,
            ct);
        infectedResult.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        infectedResult.PrimarySignatureName.Should().Contain(ClamAvContainerFixture.CustomMarkerOneSignature);

        var traversalResult = await scanClient.ScanLocalFileAsync($"../{outsideName}", cancellationToken: ct);
        traversalResult.Verdict.Should().Be(ClamAvScanVerdict.Failed);
        traversalResult.FailureCode.Should().Be(ClamAvFailureCode.InvalidPath);

        using var contClient = fixture.CreateClient(enableLocalMount: true, useContScan: true);
        var archiveResult = await contClient.ScanLocalFileAsync(archiveName, cancellationToken: ct);
        archiveResult.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        archiveResult.ScanMode.Should().Be(ClamAvScanMode.LocalMountContScan);
        archiveResult.Findings.Should()
            .Contain(f =>
                f.SignatureName.Contains(ClamAvContainerFixture.CustomMarkerOneSignature, StringComparison.Ordinal)
                || f.SignatureName.Contains(ClamAvContainerFixture.CustomMarkerTwoSignature, StringComparison.Ordinal));
    }

    [Fact]
    public async Task ExternalVolumeSignatureUpdateAndReloadAsyncDetectsNewSignatureInRealClamdAsync()
    {
        Assert.SkipUnless(fixture.IsEnabled, fixture.SkipReason);

        using var client = fixture.CreateClient();
        var ct = TestContext.Current.CancellationToken;
        var reloadPayload = Encoding.UTF8.GetBytes($"ADASKO-CLAMAV-RELOAD-TEST-{Guid.NewGuid():N}");
        const string signatureName = "Test.Custom.ReloadedMarker";

        var beforeReload = await client.ScanBytesAsync(reloadPayload, ct);
        beforeReload.Verdict.Should().Be(ClamAvScanVerdict.Clean);

        // Simulate an external updater atomically placing a new signature file inside /var/lib/clamav.
        var signatureFileName = $"reloaded-{Guid.NewGuid():N}.hdb";
        var hdbLine = ClamAvContainerFixture.BuildHdbEntry(reloadPayload, signatureName) + "\n";
        await fixture.StageSignatureDatabaseFileAsync(signatureFileName, hdbLine, ct);

        await client.ReloadAsync(ct);

        // zRELOAD executes asynchronously inside clamd; poll briefly until the swapped engine serves the new signature.
        ClamAvScanResult? afterReload = null;
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(15))
        {
            afterReload = await client.ScanBytesAsync(reloadPayload, ct);
            if (afterReload.Verdict == ClamAvScanVerdict.Infected)
            {
                break;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(200), ct);
        }

        afterReload.Should().NotBeNull();
        afterReload.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        afterReload.PrimarySignatureName.Should().Contain(signatureName);
    }
}
