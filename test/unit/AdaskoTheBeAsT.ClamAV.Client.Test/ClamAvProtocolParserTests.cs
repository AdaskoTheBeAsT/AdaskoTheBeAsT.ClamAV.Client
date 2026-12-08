using System;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.Test;

public sealed class ClamAvProtocolParserTests
{
    [Fact]
    public void ParseVersionResponseParsesStandardClamdFormat()
    {
        var result = ClamAvProtocolParser.ParseVersionResponse("ClamAV 1.4.2/27541/Thu Feb 20 08:15:30 2025");

        result.RawVersion.Should().Be("ClamAV 1.4.2/27541/Thu Feb 20 08:15:30 2025");
        result.EngineVersion.Should().Be("1.4.2");
        result.SignatureDatabaseVersion.Should().Be("27541");
        result.SignatureDatabaseTimestampRaw.Should().Be("Thu Feb 20 08:15:30 2025");
        result.SignatureDatabaseTimestampUtc.Should().Be(new DateTimeOffset(2025, 2, 20, 8, 15, 30, TimeSpan.Zero));
    }

    [Fact]
    public void ParseVersionResponseParsesSingleDigitDayWithDoubleSpace()
    {
        var result = ClamAvProtocolParser.ParseVersionResponse("ClamAV 1.4.2/27542/Wed Feb  5 04:05:06 2025");

        result.EngineVersion.Should().Be("1.4.2");
        result.SignatureDatabaseVersion.Should().Be("27542");
        result.SignatureDatabaseTimestampUtc.Should().Be(new DateTimeOffset(2025, 2, 5, 4, 5, 6, TimeSpan.Zero));
    }

    [Fact]
    public void ParseVersionResponseHandlesMissingPrefixAndUnparseableTimestamp()
    {
        var result = ClamAvProtocolParser.ParseVersionResponse("1.4.3/27600/not-a-date");

        result.EngineVersion.Should().Be("1.4.3");
        result.SignatureDatabaseVersion.Should().Be("27600");
        result.SignatureDatabaseTimestampRaw.Should().Be("not-a-date");
        result.SignatureDatabaseTimestampUtc.Should().BeNull();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void ParseVersionResponseThrowsOnEmptyInput(string raw)
    {
        var act = () => ClamAvProtocolParser.ParseVersionResponse(raw);

        act.Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void ParseScanResponseMapsCleanReply()
    {
        var version = new ClamAvVersionInfo
        {
            RawVersion = "ClamAV 1.4.2/27541",
            EngineVersion = "1.4.2",
            SignatureDatabaseVersion = "27541",
        };

        var result = ClamAvProtocolParser.ParseScanResponse(
            "stream: OK",
            "stream",
            ClamAvTransportMode.Tcp,
            ClamAvScanMode.InStream,
            scannedBytes: 128,
            duration: TimeSpan.FromMilliseconds(15),
            version: version);

        result.Verdict.Should().Be(ClamAvScanVerdict.Clean);
        result.FailureCode.Should().Be(ClamAvFailureCode.None);
        result.Findings.Should().BeEmpty();
        result.IsClean.Should().BeTrue();
        result.IsInfected.Should().BeFalse();
        result.PrimarySignatureName.Should().BeNull();
        result.ScannedBytes.Should().Be(128);
        result.EngineVersion.Should().Be("1.4.2");
        result.SignatureDatabaseVersion.Should().Be("27541");
        result.TransportMode.Should().Be(ClamAvTransportMode.Tcp);
        result.ScanMode.Should().Be(ClamAvScanMode.InStream);
        result.ErrorMessage.Should().BeNull();
    }

    [Fact]
    public void ParseScanResponseMapsInfectedSignatureAndCategory()
    {
        var result = ClamAvProtocolParser.ParseScanResponse(
            "stream: Win.Test.EICAR_HDB-1 FOUND",
            "stream",
            ClamAvTransportMode.UnixDomainSocket,
            ClamAvScanMode.InStream,
            scannedBytes: 68,
            duration: TimeSpan.FromMilliseconds(5),
            version: null);

        result.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        result.FailureCode.Should().Be(ClamAvFailureCode.None);
        result.IsInfected.Should().BeTrue();
        result.IsClean.Should().BeFalse();
        result.PrimarySignatureName.Should().Be("Win.Test.EICAR_HDB-1");
        result.Findings.Should().ContainSingle();
        result.Findings[0].SignatureName.Should().Be("Win.Test.EICAR_HDB-1");
        result.Findings[0].Category.Should().Be("Win");
        result.Findings[0].IsHeuristic.Should().BeFalse();
    }

    [Fact]
    public void ParseScanResponseMapsHeuristicsLimitsExceededToIncomplete()
    {
        var result = ClamAvProtocolParser.ParseScanResponse(
            "stream: Heuristics.Limits.Exceeded.MaxFiles FOUND",
            "stream",
            ClamAvTransportMode.Tcp,
            ClamAvScanMode.InStream,
            scannedBytes: 1024,
            duration: TimeSpan.FromMilliseconds(20),
            version: null);

        result.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        result.FailureCode.Should().Be(ClamAvFailureCode.HeuristicsLimitsExceeded);
        result.Findings.Should().ContainSingle();
        result.Findings[0].Category.Should().Be("Heuristics");
        result.Findings[0].IsHeuristic.Should().BeTrue();
    }

    [Fact]
    public void ParseScanResponseMapsHeuristicsEncryptedToIncomplete()
    {
        var result = ClamAvProtocolParser.ParseScanResponse(
            "stream: Heuristics.Encrypted.Zip FOUND",
            "stream",
            ClamAvTransportMode.Tcp,
            ClamAvScanMode.InStream,
            scannedBytes: 512,
            duration: TimeSpan.FromMilliseconds(8),
            version: null);

        result.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        result.FailureCode.Should().Be(ClamAvFailureCode.EncryptedContent);
        result.Findings.Should().ContainSingle();
        result.Findings[0].IsHeuristic.Should().BeTrue();
    }

    [Fact]
    public void ParseScanResponsePreservesPrecedenceInfectedOverIncompleteAndFailed()
    {
        var raw = string.Join(
            '\n',
            "/mnt/a.zip: Heuristics.Limits.Exceeded.MaxScanSize FOUND",
            "/mnt/a.zip: Win.Trojan.Sample-1 FOUND",
            "/mnt/a.zip: Read error. ERROR");

        var result = ClamAvProtocolParser.ParseScanResponse(
            raw,
            "/mnt/a.zip",
            ClamAvTransportMode.Tcp,
            ClamAvScanMode.LocalMountContScan,
            scannedBytes: 4096,
            duration: TimeSpan.FromMilliseconds(40),
            version: null);

        result.Verdict.Should().Be(ClamAvScanVerdict.Infected);
        result.FailureCode.Should().Be(ClamAvFailureCode.None);
        result.Findings.Should().HaveCount(2);
        result.Findings[0].SignatureName.Should().Be("Heuristics.Limits.Exceeded.MaxScanSize");
        result.Findings[1].SignatureName.Should().Be("Win.Trojan.Sample-1");
    }

    [Fact]
    public void ParseScanResponsePreservesPrecedenceIncompleteOverFailedAndClean()
    {
        var raw = string.Join(
            '\n',
            "/mnt/a.zip: OK",
            "/mnt/a.zip: Heuristics.Encrypted.PDF FOUND",
            "/mnt/a.zip: Unexpected error. ERROR");

        var result = ClamAvProtocolParser.ParseScanResponse(
            raw,
            "/mnt/a.zip",
            ClamAvTransportMode.Tcp,
            ClamAvScanMode.LocalMountContScan,
            scannedBytes: 2048,
            duration: TimeSpan.FromMilliseconds(12),
            version: null);

        result.Verdict.Should().Be(ClamAvScanVerdict.Incomplete);
        result.FailureCode.Should().Be(ClamAvFailureCode.EncryptedContent);
    }

    [Theory]
    [InlineData("INSTREAM size limit exceeded. ERROR", ClamAvScanVerdict.Incomplete, ClamAvFailureCode.PayloadTooLarge)]
    [InlineData(
        "stream: INSTREAM size limit exceeded. ERROR",
        ClamAvScanVerdict.Incomplete,
        ClamAvFailureCode.PayloadTooLarge)]
    [InlineData(
        "stream: lstat() failed: No such file or directory. ERROR",
        ClamAvScanVerdict.Failed,
        ClamAvFailureCode.FileNotFound)]
    [InlineData("stream: Access denied. ERROR", ClamAvScanVerdict.Failed, ClamAvFailureCode.InvalidPath)]
    [InlineData("stream: Permission denied. ERROR", ClamAvScanVerdict.Failed, ClamAvFailureCode.InvalidPath)]
    [InlineData("stream: Unknown scanner error. ERROR", ClamAvScanVerdict.Failed, ClamAvFailureCode.ProtocolError)]
    [InlineData("stream:  FOUND", ClamAvScanVerdict.Failed, ClamAvFailureCode.ProtocolError)]
    [InlineData("stream: BOGUS_TOKEN", ClamAvScanVerdict.Failed, ClamAvFailureCode.ProtocolError)]
    [InlineData("other: OK", ClamAvScanVerdict.Failed, ClamAvFailureCode.ProtocolError)]
    [InlineData("", ClamAvScanVerdict.Failed, ClamAvFailureCode.ProtocolError)]
    public void ParseScanResponseMapsErrorAndEdgeResponsesFailClosed(
        string raw,
        ClamAvScanVerdict expectedVerdict,
        ClamAvFailureCode expectedFailureCode)
    {
        var result = ClamAvProtocolParser.ParseScanResponse(
            raw,
            "stream",
            ClamAvTransportMode.Tcp,
            ClamAvScanMode.InStream,
            scannedBytes: 10,
            duration: TimeSpan.FromMilliseconds(1),
            version: null);

        result.Verdict.Should().Be(expectedVerdict);
        result.FailureCode.Should().Be(expectedFailureCode);
        result.ErrorMessage.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public void CreateFindingHandlesSignatureWithoutDot()
    {
        var finding = ClamAvProtocolParser.CreateFinding("Eicar-Signature");

        finding.SignatureName.Should().Be("Eicar-Signature");
        finding.Category.Should().BeNull();
        finding.IsHeuristic.Should().BeFalse();
    }
}
