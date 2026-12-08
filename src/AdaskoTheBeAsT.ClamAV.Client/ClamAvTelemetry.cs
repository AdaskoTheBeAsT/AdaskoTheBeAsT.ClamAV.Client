using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Reflection;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Standard <see cref="System.Diagnostics.ActivitySource"/> and <see cref="System.Diagnostics.Metrics.Meter"/>
/// instrumentation for ClamAV client operations with zero OpenTelemetry package dependency.
/// </summary>
public static class ClamAvTelemetry
{
    /// <summary>ActivitySource name for OpenTelemetry tracing subscriptions.</summary>
    public const string ActivitySourceName = "AdaskoTheBeAsT.ClamAV.Client";

    /// <summary>Meter name for OpenTelemetry metrics subscriptions.</summary>
    public const string MeterName = "AdaskoTheBeAsT.ClamAV.Client";

    private static readonly string _instrumentVersion =
        typeof(ClamAvTelemetry).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion
        ?? typeof(ClamAvTelemetry).Assembly.GetName().Version?.ToString()
        ?? "1.0.0";

    internal static readonly ActivitySource ActivitySource = new(ActivitySourceName, _instrumentVersion);

    internal static readonly Meter Meter = new(MeterName, _instrumentVersion);

    internal static readonly Counter<long> ScansTotal = Meter.CreateCounter<long>(
        name: "clamav.scans.total",
        unit: "{scan}",
        description: "Total number of ClamAV scan operations by verdict, failure code, transport, and scan mode.");

    internal static readonly Histogram<double> ScanDurationMilliseconds = Meter.CreateHistogram<double>(
        name: "clamav.scan.duration",
        unit: "ms",
        description: "Duration of ClamAV scan operations in milliseconds.");

    internal static readonly Histogram<long> ScanBytes = Meter.CreateHistogram<long>(
        name: "clamav.scan.bytes",
        unit: "By",
        description: "Size of payloads scanned by ClamAV in bytes.");

    internal static readonly Counter<long> CommandsTotal = Meter.CreateCounter<long>(
        name: "clamav.commands.total",
        unit: "{command}",
        description: "Total number of operational clamd commands (ping, version, stats, reload) by outcome.");

    internal static Activity? StartScanActivity(
        ClamAvTransportMode transportMode,
        ClamAvScanMode scanMode)
    {
        var activity = ActivitySource.StartActivity("clamav.scan", ActivityKind.Client);
        if (activity is null)
        {
            return null;
        }

        activity.SetTag("clamav.transport", transportMode.ToString());
        activity.SetTag("clamav.scan_mode", scanMode.ToString());
        return activity;
    }

    internal static void RecordScanResult(
        Activity? activity,
        ClamAvScanResult result)
    {
        var tags = new TagList
        {
            {
                "verdict", result.Verdict.ToString()
            },
            {
                "failure_code", result.FailureCode.ToString()
            },
            {
                "transport", result.TransportMode.ToString()
            },
            {
                "scan_mode", result.ScanMode.ToString()
            },
        };

        ScansTotal.Add(1, tags);
        ScanDurationMilliseconds.Record(result.Duration.TotalMilliseconds, tags);
        if (result.ScannedBytes >= 0)
        {
            ScanBytes.Record(result.ScannedBytes, tags);
        }

        if (activity is null)
        {
            return;
        }

        activity.SetTag("clamav.verdict", result.Verdict.ToString());
        activity.SetTag("clamav.failure_code", result.FailureCode.ToString());
        activity.SetTag("clamav.scan.bytes", result.ScannedBytes);
        activity.SetTag("clamav.findings.count", result.Findings.Count);
        if (!string.IsNullOrEmpty(result.SignatureDatabaseVersion))
        {
            activity.SetTag("clamav.db.version", result.SignatureDatabaseVersion);
        }

        if (result.Verdict == ClamAvScanVerdict.Failed)
        {
            activity.SetStatus(ActivityStatusCode.Error, result.ErrorMessage ?? result.FailureCode.ToString());
        }
    }

    internal static void RecordCommand(
        string commandName,
        ClamAvTransportMode transportMode,
        bool succeeded)
    {
        var tags = new TagList
        {
            {
                "command", commandName
            },
            {
                "transport", transportMode.ToString()
            },
            {
                "outcome", succeeded ? "ok" : "error"
            },
        };
        CommandsTotal.Add(1, tags);
    }
}
