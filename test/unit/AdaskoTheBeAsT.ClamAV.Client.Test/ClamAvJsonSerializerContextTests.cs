using System;
using System.Text.Json;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.Test;

public sealed class ClamAvJsonSerializerContextTests
{
    [Fact]
    public void SourceGeneratedContextRoundTripsScanResultAndHealthStatus()
    {
        var original = new ClamAvScanResult
        {
            Verdict = ClamAvScanVerdict.Infected,
            FailureCode = ClamAvFailureCode.None,
            Findings =
            [
                new ClamAvScanFinding
                {
                    SignatureName = "Win.Test.EICAR_HDB-1",
                    Category = "Win",
                    IsHeuristic = false,
                },
            ],
            ScannedBytes = 68,
            EngineVersion = "1.4.2",
            SignatureDatabaseVersion = "27541",
            TransportMode = ClamAvTransportMode.Tcp,
            ScanMode = ClamAvScanMode.InStream,
            Duration = TimeSpan.FromMilliseconds(14),
            RawResponse = "stream: Win.Test.EICAR_HDB-1 FOUND",
        };

        var json = JsonSerializer.Serialize(original, ClamAvJsonSerializerContext.Default.ClamAvScanResult);
        json.Should().Contain("\"verdict\"");
        json.Should().NotContain("\"isClean\"");
        json.Should().NotContain("\"errorMessage\"");

        var roundTripped = JsonSerializer.Deserialize(json, ClamAvJsonSerializerContext.Default.ClamAvScanResult);
        roundTripped.Should().NotBeNull();
        roundTripped.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        roundTripped.Findings.Should().ContainSingle();
        roundTripped.PrimarySignatureName.Should().Be("Win.Test.EICAR_HDB-1");

        var health = new ClamAvHealthStatus
        {
            IsHealthy = true,
            Latency = TimeSpan.FromMilliseconds(3),
            Version = new ClamAvVersionInfo
            {
                RawVersion = "ClamAV 1.4.2/27541",
                EngineVersion = "1.4.2",
                SignatureDatabaseVersion = "27541",
            },
        };

        var healthJson = JsonSerializer.Serialize(health, ClamAvJsonSerializerContext.Default.ClamAvHealthStatus);
        var healthCopy = JsonSerializer.Deserialize(healthJson, ClamAvJsonSerializerContext.Default.ClamAvHealthStatus);
        healthCopy.Should().NotBeNull();
        healthCopy.IsHealthy.Should().BeTrue();
        healthCopy.Version.Should().NotBeNull();
        healthCopy.Version.EngineVersion.Should().Be("1.4.2");
    }
}
