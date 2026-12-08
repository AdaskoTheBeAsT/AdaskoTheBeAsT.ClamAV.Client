using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Moq;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.Test;

public sealed class ClamAvHealthCheckTests
{
    [Fact]
    public void ConstructorThrowsWhenClientIsNull()
    {
        var act = () => new ClamAvHealthCheck(client: null!);

        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public async Task CheckHealthAsyncReturnsHealthyWithVersionMetadataAsync()
    {
        var client = new Mock<IClamAvClient>(MockBehavior.Strict);
        client.Setup(c => c.CheckHealthAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new ClamAvHealthStatus
                {
                    IsHealthy = true,
                    Latency = TimeSpan.FromMilliseconds(12.345),
                    Version = new ClamAvVersionInfo
                    {
                        RawVersion = "ClamAV 1.4.2/27541",
                        EngineVersion = "1.4.2",
                        SignatureDatabaseVersion = "27541",
                    },
                });

        var healthCheck = new ClamAvHealthCheck(client.Object);
        var result = await healthCheck.CheckHealthAsync(
            new HealthCheckContext(),
            TestContext.Current.CancellationToken);

        result.Status.Should().Be(HealthStatus.Healthy);
        result.Data.Should().ContainKey("latencyMs");
        result.Data["engineVersion"].Should().Be("1.4.2");
        result.Data["signatureDatabaseVersion"].Should().Be("27541");
    }

    [Fact]
    public async Task CheckHealthAsyncReturnsUnhealthyWhenDaemonIsDownAsync()
    {
        var client = new Mock<IClamAvClient>(MockBehavior.Strict);
        client.Setup(c => c.CheckHealthAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new ClamAvHealthStatus
                {
                    IsHealthy = false,
                    Latency = TimeSpan.FromMilliseconds(5),
                    ErrorMessage = "Connection refused.",
                });

        var healthCheck = new ClamAvHealthCheck(client.Object);
        var result = await healthCheck.CheckHealthAsync(
            new HealthCheckContext(),
            TestContext.Current.CancellationToken);

        result.Status.Should().Be(HealthStatus.Unhealthy);
        result.Description.Should().Be("Connection refused.");
        result.Data.Should().ContainKey("latencyMs");
    }
}
