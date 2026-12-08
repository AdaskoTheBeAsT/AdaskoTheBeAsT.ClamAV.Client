using System;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.Test;

public sealed class ClamAvClientOptionsTests
{
    [Fact]
    public void DefaultOptionsAreValid()
    {
        var options = new ClamAvClientOptions();

        var act = options.Validate;

        act.Should().NotThrow();
    }

    [Fact]
    public void ValidateRejectsInvalidTransportMode()
    {
        var options = new ClamAvClientOptions
        {
            TransportMode = (ClamAvTransportMode)99,
        };

        options.Invoking(o => o.Validate()).Should().Throw<InvalidOperationException>();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void ValidateRejectsEmptyHostForTcpAndTls(string host)
    {
        var tcpOptions = new ClamAvClientOptions
        {
            TransportMode = ClamAvTransportMode.Tcp,
            Host = host,
        };
        var tlsOptions = new ClamAvClientOptions
        {
            TransportMode = ClamAvTransportMode.Tls,
            Host = host,
        };

        tcpOptions.Invoking(o => o.Validate()).Should().Throw<InvalidOperationException>();
        tlsOptions.Invoking(o => o.Validate()).Should().Throw<InvalidOperationException>();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public void ValidateRejectsOutOfRangePort(int port)
    {
        var options = new ClamAvClientOptions
        {
            Port = port,
        };

        options.Invoking(o => o.Validate()).Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void ValidateRequiresUnixSocketPathWhenUsingUnixDomainSocket()
    {
        var invalid = new ClamAvClientOptions
        {
            TransportMode = ClamAvTransportMode.UnixDomainSocket,
            UnixSocketPath = "  ",
        };
        var valid = new ClamAvClientOptions
        {
            TransportMode = ClamAvTransportMode.UnixDomainSocket,
            UnixSocketPath = "/run/clamav/clamd.ctl",
        };

        invalid.Invoking(o => o.Validate()).Should().Throw<InvalidOperationException>();
        valid.Invoking(o => o.Validate()).Should().NotThrow();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-10)]
    [InlineData(ClamAvClientOptions.AbsoluteMaximumFileBytes + 1)]
    public void ValidateRejectsInvalidMaximumFileBytes(long maxBytes)
    {
        var options = new ClamAvClientOptions
        {
            MaximumFileBytes = maxBytes,
        };

        options.Invoking(o => o.Validate()).Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void ValidateRejectsInvalidTimeoutsAndBufferSizes()
    {
        new ClamAvClientOptions
            {
                ConnectTimeout = TimeSpan.Zero,
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                ConnectTimeout = TimeSpan.FromMinutes(11),
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                ScanTimeout = TimeSpan.Zero,
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                ScanTimeout = TimeSpan.FromHours(2),
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                CommandTimeout = TimeSpan.Zero,
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                VersionCacheDuration = TimeSpan.FromSeconds(-1),
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                VersionCacheDuration = TimeSpan.FromDays(2),
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                ChunkSize = ClamAvClientOptions.MinimumChunkSize - 1,
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                ChunkSize = ClamAvClientOptions.MaximumChunkSize + 1,
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                MaxResponseBytes = 512,
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                MaxResponseBytes = (1024 * 1024) + 1,
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
    }

    [Fact]
    public void ValidateRejectsInvalidNestedOptions()
    {
        new ClamAvClientOptions
            {
                Tls = null!,
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                LocalMount = null!,
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                LocalMount = new ClamAvLocalMountOptions
                {
                    Enabled = true,
                    LocalRootDirectory = string.Empty,
                },
            }
            .Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                LocalMount = new ClamAvLocalMountOptions
                {
                    Enabled = true,
                    LocalRootDirectory = "bad\npath",
                },
            }
            .Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
        new ClamAvClientOptions
            {
                LocalMount = new ClamAvLocalMountOptions
                {
                    Enabled = true,
                    LocalRootDirectory = Environment.CurrentDirectory,
                    DaemonRootDirectory = "/bad\0root",
                },
            }.Invoking(o => o.Validate())
            .Should()
            .Throw<InvalidOperationException>();
    }

    [Fact]
    public void OptionsValidatorReturnsSuccessAndFailureAppropriately()
    {
        var validator = new ClamAvClientOptionsValidator();

        validator.Validate(name: null, new ClamAvClientOptions()).Succeeded.Should().BeTrue();
        validator.Validate(name: null, options: null!).Failed.Should().BeTrue();
        validator.Validate(
                name: null,
                new ClamAvClientOptions
                {
                    Port = 0,
                })
            .Failed.Should()
            .BeTrue();
    }

    [Fact]
    public void CloneProducesIndependentCopyOfNestedOptions()
    {
        var original = new ClamAvClientOptions
        {
            Host = "clamd.internal",
            Port = 3311,
            Tls = new ClamAvTlsOptions
            {
                TargetHost = "clamd.tls",
            },
            LocalMount = new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = Environment.CurrentDirectory,
                UseContScan = true,
            },
        };

        var clone = original.Clone();
        original.Host = "mutated";
        original.Tls.TargetHost = "mutated.tls";
        original.LocalMount.UseContScan = false;

        clone.Host.Should().Be("clamd.internal");
        clone.Tls.TargetHost.Should().Be("clamd.tls");
        clone.LocalMount.UseContScan.Should().BeTrue();
    }
}
