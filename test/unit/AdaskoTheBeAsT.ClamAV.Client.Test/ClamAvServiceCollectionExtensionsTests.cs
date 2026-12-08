using System;
using System.Collections.Generic;
using AwesomeAssertions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.Test;

public sealed class ClamAvServiceCollectionExtensionsTests
{
    [Fact]
    public void AddClamAvClientWithActionRegistersSingletonAndHealthCheck()
    {
        var services = new ServiceCollection();
        services.AddClamAvClient(o =>
        {
            o.Host = "clamd.local";
            o.Port = 3311;
            o.MaximumFileBytes = 1024 * 1024;
        });

        using var provider = services.BuildServiceProvider();
        var client1 = provider.GetRequiredService<IClamAvClient>();
        var client2 = provider.GetRequiredService<IClamAvClient>();
        var healthCheck = provider.GetRequiredService<ClamAvHealthCheck>();

        client1.Should().BeSameAs(client2);
        client1.MaximumFileBytes.Should().Be(1024 * 1024);
        healthCheck.Should().NotBeNull();
    }

    [Fact]
    public void AddClamAvClientWithConfigurationBindsNestedSettings()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["ClamAv:TransportMode"] = "UnixDomainSocket",
                    ["ClamAv:UnixSocketPath"] = "/run/clamav/clamd.ctl",
                    ["ClamAv:MaximumFileBytes"] = "4194304",
                })
            .Build();

        var services = new ServiceCollection();
        services.AddClamAvClient(configuration);

        using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IClamAvClient>();
        client.MaximumFileBytes.Should().Be(4_194_304);
    }

    [Fact]
    public void AddKeyedClamAvClientRegistersIndependentInstances()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["SecondaryClam:Host"] = "127.0.0.1",
                    ["SecondaryClam:Port"] = "3312",
                    ["SecondaryClam:MaximumFileBytes"] = "2048",
                })
            .Build();

        var services = new ServiceCollection();
        services.AddKeyedClamAvClient("primary", o => o.MaximumFileBytes = 1024);
        services.AddKeyedClamAvClient("secondary", configuration, "SecondaryClam");

        using var provider = services.BuildServiceProvider();
        var primary = provider.GetRequiredKeyedService<IClamAvClient>("primary");
        var secondary = provider.GetRequiredKeyedService<IClamAvClient>("secondary");

        primary.MaximumFileBytes.Should().Be(1024);
        secondary.MaximumFileBytes.Should().Be(2048);
        primary.Should().NotBeSameAs(secondary);
    }

    [Fact]
    public void AddClamAvClientFailsValidationWhenOptionsAreInvalid()
    {
        var services = new ServiceCollection();
        services.AddClamAvClient(o => o.Port = 0);

        using var provider = services.BuildServiceProvider();
        var act = () => provider.GetRequiredService<IClamAvClient>();

        act.Should().Throw<OptionsValidationException>();
    }
}
