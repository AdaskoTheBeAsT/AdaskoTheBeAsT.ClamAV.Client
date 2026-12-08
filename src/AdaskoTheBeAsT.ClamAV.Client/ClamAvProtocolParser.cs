using System;
using System.Collections.Generic;
using System.Globalization;

namespace AdaskoTheBeAsT.ClamAV.Client;

internal static class ClamAvProtocolParser
{
    private const string FoundSuffix = " FOUND";
    private const string ErrorSuffix = " ERROR";
    private const string HeuristicsPrefix = "Heuristics.";
    private const string HeuristicsLimitsPrefix = "Heuristics.Limits.Exceeded";
    private const string HeuristicsEncryptedPrefix = "Heuristics.Encrypted";
    private const string SizeLimitToken = "size limit exceeded";

    private static readonly string[] _versionTimestampFormats =
    [
        "ddd MMM d HH:mm:ss yyyy",
        "ddd MMM  d HH:mm:ss yyyy",
        "ddd MMM dd HH:mm:ss yyyy",
    ];

    public static ClamAvVersionInfo ParseVersionResponse(string rawResponse)
    {
        var trimmed = (rawResponse ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            throw new InvalidOperationException("ClamAV returned an empty VERSION response.");
        }

        var parts = trimmed.Split('/');
        string? engineVersion = null;
        if (parts.Length >= 1
            && !string.IsNullOrWhiteSpace(parts[0]))
        {
            var first = parts[0].Trim();
            engineVersion = first.StartsWith("ClamAV ", StringComparison.OrdinalIgnoreCase)
                ? first["ClamAV ".Length..].Trim()
                : first;
        }

        var dbVersion = parts.Length >= 2 && !string.IsNullOrWhiteSpace(parts[1])
            ? parts[1].Trim()
            : null;

        var timestampRaw = parts.Length >= 3 && !string.IsNullOrWhiteSpace(parts[2])
            ? parts[2].Trim()
            : null;

        DateTimeOffset? parsedTimestamp = null;
        if (timestampRaw is not null
            && (DateTimeOffset.TryParseExact(
                    timestampRaw,
                    _versionTimestampFormats,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AllowWhiteSpaces | DateTimeStyles.AssumeUniversal,
                    out var exact)
                || DateTimeOffset.TryParse(
                    timestampRaw,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AllowWhiteSpaces | DateTimeStyles.AssumeUniversal,
                    out exact)))
        {
            parsedTimestamp = exact.ToUniversalTime();
        }

        return new ClamAvVersionInfo
        {
            RawVersion = trimmed,
            EngineVersion = engineVersion,
            SignatureDatabaseVersion = dbVersion,
            SignatureDatabaseTimestampRaw = timestampRaw,
            SignatureDatabaseTimestampUtc = parsedTimestamp,
        };
    }

    public static ClamAvScanResult ParseScanResponse(
        string rawResponse,
        string expectedPrefix,
        ClamAvTransportMode transportMode,
        ClamAvScanMode scanMode,
        long scannedBytes,
        TimeSpan duration,
        ClamAvVersionInfo? version)
    {
        var context = new ScanResultContext(transportMode, scanMode, scannedBytes, duration, version, rawResponse);

        if (string.IsNullOrWhiteSpace(rawResponse))
        {
            return CreateResult(
                ClamAvScanVerdict.Failed,
                ClamAvFailureCode.ProtocolError,
                [],
                context,
                "ClamAV returned an empty scan response.");
        }

        var state = new ParseState();
        var prefixToken = expectedPrefix + ": ";

        foreach (var rawLine in rawResponse.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.TrimEnd('\r').Trim();
            if (string.IsNullOrEmpty(line))
            {
                continue;
            }

            if (!line.StartsWith(prefixToken, StringComparison.Ordinal))
            {
                ClassifyUnprefixedLine(line, state);
                continue;
            }

            ClassifyPayload(line[prefixToken.Length..].Trim(), state);
        }

        return BuildFinalResult(state, context);
    }

    public static ClamAvScanFinding CreateFinding(string signatureName)
    {
        var trimmed = signatureName.Trim();
        var dotIndex = trimmed.IndexOf('.', StringComparison.Ordinal);
        var category = dotIndex > 0 ? trimmed[..dotIndex] : null;
        var isHeuristic = trimmed.StartsWith(HeuristicsPrefix, StringComparison.OrdinalIgnoreCase);

        return new ClamAvScanFinding
        {
            SignatureName = trimmed,
            Category = category,
            IsHeuristic = isHeuristic,
        };
    }

    private static void ClassifyUnprefixedLine(
        string line,
        ParseState state)
    {
        if (line.Contains(SizeLimitToken, StringComparison.OrdinalIgnoreCase))
        {
            state.SetIncomplete(ClamAvFailureCode.PayloadTooLarge, line);
            return;
        }

        state.SetFailed(ClassifyErrorLine(line), line);
    }

    private static void ClassifyPayload(
        string payload,
        ParseState state)
    {
        if (string.Equals(payload, "OK", StringComparison.Ordinal))
        {
            state.HasClean = true;
            return;
        }

        if (payload.EndsWith(FoundSuffix, StringComparison.Ordinal))
        {
            ClassifyFoundPayload(payload, state);
            return;
        }

        if (payload.Contains(SizeLimitToken, StringComparison.OrdinalIgnoreCase))
        {
            state.SetIncomplete(ClamAvFailureCode.PayloadTooLarge, payload);
            return;
        }

        if (payload.EndsWith(ErrorSuffix, StringComparison.Ordinal))
        {
            state.SetFailed(ClassifyErrorLine(payload), payload);
            return;
        }

        state.SetFailed(ClamAvFailureCode.ProtocolError, $"Unexpected ClamAV response payload: '{payload}'.");
    }

    private static void ClassifyFoundPayload(
        string payload,
        ParseState state)
    {
        var signature = payload[..^FoundSuffix.Length].Trim();
        if (string.IsNullOrEmpty(signature))
        {
            state.SetFailed(ClamAvFailureCode.ProtocolError, "ClamAV returned FOUND with an empty signature name.");
            return;
        }

        state.Findings.Add(CreateFinding(signature));

        if (signature.StartsWith(HeuristicsLimitsPrefix, StringComparison.OrdinalIgnoreCase))
        {
            state.SetIncomplete(ClamAvFailureCode.HeuristicsLimitsExceeded, payload);
            return;
        }

        if (signature.StartsWith(HeuristicsEncryptedPrefix, StringComparison.OrdinalIgnoreCase))
        {
            state.SetIncomplete(ClamAvFailureCode.EncryptedContent, payload);
            return;
        }

        state.HasInfected = true;
    }

    private static ClamAvFailureCode ClassifyErrorLine(string message)
    {
        if (message.Contains("No such file", StringComparison.OrdinalIgnoreCase)
            || message.Contains("lstat() failed", StringComparison.OrdinalIgnoreCase))
        {
            return ClamAvFailureCode.FileNotFound;
        }

        if (message.Contains("Access denied", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Permission denied", StringComparison.OrdinalIgnoreCase))
        {
            return ClamAvFailureCode.InvalidPath;
        }

        return ClamAvFailureCode.ProtocolError;
    }

    private static ClamAvScanResult BuildFinalResult(
        ParseState state,
        ScanResultContext context)
    {
        // Precedence: Infected > Incomplete > Failed > Clean (fail-closed, never mask malware).
        if (state.HasInfected)
        {
            return CreateResult(
                ClamAvScanVerdict.Infected,
                ClamAvFailureCode.None,
                state.Findings,
                context,
                errorMessage: null);
        }

        if (state.IncompleteCode != ClamAvFailureCode.None)
        {
            return CreateResult(
                ClamAvScanVerdict.Incomplete,
                state.IncompleteCode,
                state.Findings,
                context,
                state.FirstErrorMessage);
        }

        if (state.FailedCode != ClamAvFailureCode.None
            || !state.HasClean)
        {
            var code = state.FailedCode != ClamAvFailureCode.None
                ? state.FailedCode
                : ClamAvFailureCode.ProtocolError;
            return CreateResult(
                ClamAvScanVerdict.Failed,
                code,
                [],
                context,
                state.FirstErrorMessage ?? "ClamAV returned an unrecognized scan response.");
        }

        return CreateResult(
            ClamAvScanVerdict.Clean,
            ClamAvFailureCode.None,
            state.Findings,
            context,
            errorMessage: null);
    }

    private static ClamAvScanResult CreateResult(
        ClamAvScanVerdict verdict,
        ClamAvFailureCode failureCode,
        IReadOnlyList<ClamAvScanFinding> findings,
        ScanResultContext context,
        string? errorMessage) =>
        new()
        {
            Verdict = verdict,
            FailureCode = failureCode,
            Findings = findings,
            ScannedBytes = context.ScannedBytes,
            EngineVersion = context.Version?.EngineVersion,
            SignatureDatabaseVersion = context.Version?.SignatureDatabaseVersion,
            TransportMode = context.TransportMode,
            ScanMode = context.ScanMode,
            Duration = context.Duration,
            RawResponse = context.RawResponse,
            ErrorMessage = errorMessage,
        };

    private readonly record struct ScanResultContext(
        ClamAvTransportMode TransportMode,
        ClamAvScanMode ScanMode,
        long ScannedBytes,
        TimeSpan Duration,
        ClamAvVersionInfo? Version,
        string? RawResponse);

    private sealed class ParseState
    {
        public List<ClamAvScanFinding> Findings { get; } = [];

        public bool HasInfected { get; set; }

        public bool HasClean { get; set; }

        public ClamAvFailureCode IncompleteCode { get; private set; }

        public ClamAvFailureCode FailedCode { get; private set; }

        public string? FirstErrorMessage { get; private set; }

        public void SetIncomplete(
            ClamAvFailureCode code,
            string message)
        {
            if (IncompleteCode == ClamAvFailureCode.None)
            {
                IncompleteCode = code;
            }

            FirstErrorMessage ??= message;
        }

        public void SetFailed(
            ClamAvFailureCode code,
            string message)
        {
            if (FailedCode == ClamAvFailureCode.None)
            {
                FailedCode = code;
            }

            FirstErrorMessage ??= message;
        }
    }
}
