#pragma warning disable SCS0018, SEC0116 // Unit tests manage isolated temp directories under Path.GetTempPath().

using System;
using System.IO;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.Test;

public sealed class ClamAvLocalPathResolverTests : IDisposable
{
    private readonly string _tempRoot;

    public ClamAvLocalPathResolverTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "clamav-resolver-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public void TryResolveResolvesRegularFileUnderRootWithoutDaemonMapping()
    {
        var subDir = Path.Combine(_tempRoot, "nested");
        Directory.CreateDirectory(subDir);
        var filePath = Path.Combine(subDir, "sample.bin");
        File.WriteAllBytes(filePath, [1, 2, 3, 4, 5]);

        var resolver = new ClamAvLocalPathResolver(
            new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
            });

        var ok = resolver.TryResolve("nested/sample.bin", out var resolved, out var failureCode, out var errorMessage);

        ok.Should().BeTrue();
        failureCode.Should().Be(ClamAvFailureCode.None);
        errorMessage.Should().BeNull();
        resolved.LocalFullPath.Should().Be(Path.GetFullPath(filePath));
        resolved.DaemonPath.Should().Be(Path.GetFullPath(filePath));
        resolved.Length.Should().Be(5);
    }

    [Theory]
    [InlineData("/mnt/staging", "nested/sample.bin", "/mnt/staging/nested/sample.bin")]
    [InlineData("/mnt/staging/", "nested\\sample.bin", "/mnt/staging/nested/sample.bin")]
    [InlineData("/", "nested/sample.bin", "/nested/sample.bin")]
    public void TryResolveRemapsToDaemonRootDirectory(
        string daemonRoot,
        string relativePath,
        string expectedDaemonPath)
    {
        var subDir = Path.Combine(_tempRoot, "nested");
        Directory.CreateDirectory(subDir);
        File.WriteAllBytes(Path.Combine(subDir, "sample.bin"), [42]);

        var resolver = new ClamAvLocalPathResolver(
            new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
                DaemonRootDirectory = daemonRoot,
            });

        var ok = resolver.TryResolve(relativePath, out var resolved, out var failureCode, out _);

        ok.Should().BeTrue();
        failureCode.Should().Be(ClamAvFailureCode.None);
        resolved.DaemonPath.Should().Be(expectedDaemonPath);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("../outside.txt")]
    [InlineData("sub/../../outside.txt")]
    [InlineData("./sample.txt")]
    [InlineData("sub/./sample.txt")]
    [InlineData("/etc/passwd")]
    [InlineData("\\windows\\system32\\cmd.exe")]
    [InlineData("sample.txt/")]
    [InlineData("sub//sample.txt")]
    [InlineData("C:sample.txt")]
    [InlineData("sample.txt:ads")]
    [InlineData("sample\0.txt")]
    [InlineData("sample\n.txt")]
    public void TryResolveRejectsUnsafePaths(string unsafeRelativePath)
    {
        var resolver = new ClamAvLocalPathResolver(
            new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
            });

        var ok = resolver.TryResolve(unsafeRelativePath, out _, out var failureCode, out var errorMessage);

        ok.Should().BeFalse();
        failureCode.Should().Be(ClamAvFailureCode.InvalidPath);
        errorMessage.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public void TryResolveRejectsOverlyLongRelativePath()
    {
        var resolver = new ClamAvLocalPathResolver(
            new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
            });

        var ok = resolver.TryResolve(new string('a', 4097), out _, out var failureCode, out _);

        ok.Should().BeFalse();
        failureCode.Should().Be(ClamAvFailureCode.InvalidPath);
    }

    [Fact]
    public void TryResolveRejectsDirectoryTarget()
    {
        Directory.CreateDirectory(Path.Combine(_tempRoot, "folder"));
        var resolver = new ClamAvLocalPathResolver(
            new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
            });

        var ok = resolver.TryResolve("folder", out _, out var failureCode, out _);

        ok.Should().BeFalse();
        failureCode.Should().Be(ClamAvFailureCode.InvalidPath);
    }

    [Fact]
    public void TryResolveReturnsFileNotFoundForMissingFileOrDirectoryOrRoot()
    {
        var resolver = new ClamAvLocalPathResolver(
            new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
            });

        resolver.TryResolve("missing.bin", out _, out var missingFileCode, out _).Should().BeFalse();
        missingFileCode.Should().Be(ClamAvFailureCode.FileNotFound);

        resolver.TryResolve("missingDir/file.bin", out _, out var missingDirCode, out _).Should().BeFalse();
        missingDirCode.Should().Be(ClamAvFailureCode.FileNotFound);

        var missingRootResolver = new ClamAvLocalPathResolver(
            new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = Path.Combine(_tempRoot, "does-not-exist"),
            });
        missingRootResolver.TryResolve("file.bin", out _, out var missingRootCode, out _).Should().BeFalse();
        missingRootCode.Should().Be(ClamAvFailureCode.FileNotFound);
    }

    [Fact]
    public void TryResolveRejectsSymbolicLinksWhenSupportedByHost()
    {
        var outsideDir = Path.Combine(Path.GetTempPath(), "clamav-outside-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(outsideDir);
        try
        {
            var outsideFile = Path.Combine(outsideDir, "secret.txt");
            File.WriteAllText(outsideFile, "secret");

            var linkPath = Path.Combine(_tempRoot, "link.txt");
            try
            {
                File.CreateSymbolicLink(linkPath, outsideFile);
            }
            catch (UnauthorizedAccessException)
            {
                return;
            }
            catch (IOException)
            {
                return;
            }

            var resolver = new ClamAvLocalPathResolver(
                new ClamAvLocalMountOptions
                {
                    Enabled = true,
                    LocalRootDirectory = _tempRoot,
                });

            var ok = resolver.TryResolve("link.txt", out _, out var failureCode, out _);

            ok.Should().BeFalse();
            failureCode.Should().Be(ClamAvFailureCode.InvalidPath);
        }
        finally
        {
            if (Directory.Exists(outsideDir))
            {
                Directory.Delete(outsideDir, recursive: true);
            }
        }
    }

    [Fact]
    public void VerifyUnchangedAfterScanDetectsMutationAndDeletion()
    {
        var filePath = Path.Combine(_tempRoot, "mutable.bin");
        File.WriteAllBytes(filePath, [1, 2, 3]);

        var resolver = new ClamAvLocalPathResolver(
            new ClamAvLocalMountOptions
            {
                Enabled = true,
                LocalRootDirectory = _tempRoot,
            });
        resolver.TryResolve("mutable.bin", out var resolved, out _, out _).Should().BeTrue();

        ClamAvLocalPathResolver.VerifyUnchangedAfterScan(resolved).Should().BeTrue();

        File.WriteAllBytes(filePath, [1, 2, 3, 4]);
        ClamAvLocalPathResolver.VerifyUnchangedAfterScan(resolved).Should().BeFalse();

        File.Delete(filePath);
        ClamAvLocalPathResolver.VerifyUnchangedAfterScan(resolved).Should().BeFalse();
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }
}
