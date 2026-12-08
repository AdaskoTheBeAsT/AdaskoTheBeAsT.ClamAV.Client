using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net.Sockets;
using System.Threading.Tasks;
using AdaskoTheBeAsT.ClamAV.Client.Test.Helpers;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.Test;

public sealed class ClamAvTelemetryTests
{
    [Fact]
    public async Task ScanAndCommandsEmitActivitiesAndMetricsAsync()
    {
        var activities = new ConcurrentQueue<Activity>();
        var metricNames = new ConcurrentQueue<string>();
        var commandMeasurements = new ConcurrentQueue<(string? Command, string? Outcome)>();

        using var activityListener = new ActivityListener
        {
            ShouldListenTo =
                source => string.Equals(source.Name, ClamAvTelemetry.ActivitySourceName, StringComparison.Ordinal),
            Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activities.Enqueue,
        };
        ActivitySource.AddActivityListener(activityListener);

        using var meterListener = new MeterListener
        {
            InstrumentPublished = (
                instrument,
                listener) =>
            {
                if (string.Equals(instrument.Meter.Name, ClamAvTelemetry.MeterName, StringComparison.Ordinal))
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        meterListener.SetMeasurementEventCallback<long>((
            instrument,
            _,
            tags,
            _) =>
        {
            metricNames.Enqueue(instrument.Name);
            if (string.Equals(instrument.Name, "clamav.commands.total", StringComparison.Ordinal))
            {
                string? command = null;
                string? outcome = null;
                foreach (var tag in tags)
                {
                    if (string.Equals(tag.Key, nameof(command), StringComparison.Ordinal))
                    {
                        command = tag.Value?.ToString();
                    }
                    else if (string.Equals(tag.Key, nameof(outcome), StringComparison.Ordinal))
                    {
                        outcome = tag.Value?.ToString();
                    }
                }

                commandMeasurements.Enqueue((command, outcome));
            }
        });
        meterListener.SetMeasurementEventCallback<double>((
            instrument,
            _,
            _,
            _) => metricNames.Enqueue(instrument.Name));
        meterListener.Start();

        var factory = new RecordingClamAvConnectionFactory();
        factory.EnqueueResponse("PONG");
        factory.EnqueueResponse("RELOADING");
        factory.EnqueueResponse("UNEXPECTED");
        factory.EnqueueResponse("stream: OK");
        factory.EnqueueException(new SocketException((int)SocketError.ConnectionRefused));

        using var client = new ClamAvClient(new ClamAvClientOptions(), factory);
        var ct = TestContext.Current.CancellationToken;

        (await client.PingAsync(ct)).Should().BeTrue();
        await client.ReloadAsync(ct);
        await FluentActions.Invoking(() => client.ReloadAsync(ct)).Should().ThrowAsync<InvalidOperationException>();
        var clean = await client.ScanBytesAsync("telemetry"u8.ToArray(), ct);
        var failed = await client.ScanBytesAsync("telemetry"u8.ToArray(), ct);

        clean.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        failed.Verdict.Should().Be(ClamAvScanVerdict.Failed);

        activities.Should()
            .Contain(a =>
                string.Equals(a.OperationName, "clamav.scan", StringComparison.Ordinal)
                && a.Status == ActivityStatusCode.Unset);
        activities.Should()
            .Contain(a =>
                string.Equals(a.OperationName, "clamav.scan", StringComparison.Ordinal)
                && a.Status == ActivityStatusCode.Error);

        metricNames.Should().Contain("clamav.commands.total");
        metricNames.Should().Contain("clamav.scans.total");
        metricNames.Should().Contain("clamav.scan.duration");
        metricNames.Should().Contain("clamav.scan.bytes");
        commandMeasurements.Should().Contain(("reload", "ok"));
        commandMeasurements.Should().Contain(("reload", "error"));
    }
}
