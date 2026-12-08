using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;

namespace AdaskoTheBeAsT.ClamAV.Client;

internal sealed class ClamAvLocalPathResolver
{
    private const int MaxRelativePathLength = 4096;

    private static readonly char[] _pathSeparators = ['/', '\\'];
    private static readonly HashSet<char> _invalidFileNameChars = [.. Path.GetInvalidFileNameChars()];

    private readonly string _localRoot;
    private readonly string _localRootWithSeparator;
    private readonly string? _daemonRoot;
    private readonly char _daemonSeparator;

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "LocalRootDirectory comes from trusted server-side configuration and is canonicalized once.")]
    public ClamAvLocalPathResolver(ClamAvLocalMountOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.LocalRootDirectory);

        var fullRoot = Path.GetFullPath(options.LocalRootDirectory.Trim());
        _localRoot = TrimTrailingDirectorySeparator(fullRoot);
        _localRootWithSeparator = _localRoot.EndsWith(Path.DirectorySeparatorChar)
            ? _localRoot
            : _localRoot + Path.DirectorySeparatorChar;

        if (!string.IsNullOrWhiteSpace(options.DaemonRootDirectory))
        {
            var daemonRaw = options.DaemonRootDirectory.Trim();
            _daemonSeparator = daemonRaw.Contains('/', StringComparison.Ordinal) ? '/' : Path.DirectorySeparatorChar;
            _daemonRoot = string.Equals(daemonRaw, "/", StringComparison.Ordinal)
                ? "/"
                : daemonRaw.TrimEnd('/', '\\');
        }
        else
        {
            _daemonSeparator = Path.DirectorySeparatorChar;
            _daemonRoot = null;
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification =
            "LocalFullPath has already passed strict LocalRootDirectory confinement and reparse-point checks.")]
    public static bool VerifyUnchangedAfterScan(ResolvedClamAvFile initial)
    {
        var current = new FileInfo(initial.LocalFullPath);
        if (current.LinkTarget is not null
            || !current.Exists)
        {
            return false;
        }

        if (current.Attributes.HasFlag(FileAttributes.ReparsePoint)
            || current.Attributes.HasFlag(FileAttributes.Directory)
            || current.Attributes.HasFlag(FileAttributes.Device))
        {
            return false;
        }

        return current.Length == initial.Length
               && current.LastWriteTimeUtc.Ticks == initial.LastWriteTimeUtcTicks;
    }

    public bool TryResolve(
        string relativePath,
        out ResolvedClamAvFile resolved,
        out ClamAvFailureCode failureCode,
        out string? errorMessage)
    {
        resolved = default;

        if (!TryValidateAndSplitRelativePath(relativePath, out var segments, out errorMessage))
        {
            failureCode = ClamAvFailureCode.InvalidPath;
            return false;
        }

        if (!TryValidateRootDirectory(out failureCode, out errorMessage))
        {
            return false;
        }

        if (!TryValidateIntermediateDirectories(segments, out var parentDirectory, out failureCode, out errorMessage))
        {
            return false;
        }

        var candidatePath = ResolveLeafPath(parentDirectory, segments[^1]);
        if (!IsWithinRootBoundary(candidatePath))
        {
            failureCode = ClamAvFailureCode.InvalidPath;
            errorMessage = "Resolved path escapes the configured LocalRootDirectory.";
            return false;
        }

        if (!TryValidateLeafFile(candidatePath, out var fileInfo, out failureCode, out errorMessage))
        {
            return false;
        }

        var daemonPath = BuildDaemonPath(fileInfo.FullName, segments);
        if (daemonPath.Any(static ch => ch < 0x20))
        {
            failureCode = ClamAvFailureCode.InvalidPath;
            errorMessage = "Resolved daemon path contains control characters.";
            return false;
        }

        resolved = new ResolvedClamAvFile(
            fileInfo.FullName,
            daemonPath,
            fileInfo.Length,
            fileInfo.LastWriteTimeUtc.Ticks);
        failureCode = ClamAvFailureCode.None;
        errorMessage = null;
        return true;
    }

    private static bool TryValidateAndSplitRelativePath(
        string relativePath,
        out string[] segments,
        out string? errorMessage)
    {
        segments = [];

        if (string.IsNullOrWhiteSpace(relativePath))
        {
            errorMessage = "Relative file path cannot be empty.";
            return false;
        }

        if (relativePath.Length > MaxRelativePathLength)
        {
            errorMessage = $"Relative file path exceeds maximum length of {MaxRelativePathLength} characters.";
            return false;
        }

        if (relativePath.Any(static ch => ch < 0x20 || ch == ':'))
        {
            errorMessage =
                "Relative file path contains control characters, drive prefixes, or alternate data stream syntax.";
            return false;
        }

        if (relativePath[0] is '/' or '\\'
            || relativePath[^1] is '/' or '\\'
            || Path.IsPathRooted(relativePath))
        {
            errorMessage = "File path must be relative without leading or trailing separators.";
            return false;
        }

        var parts = relativePath.Split(_pathSeparators, StringSplitOptions.None);
        if (parts.Length == 0)
        {
            errorMessage = "Relative file path must contain at least one path segment.";
            return false;
        }

        if (!TryValidateSegments(parts, out errorMessage))
        {
            return false;
        }

        segments = parts;
        errorMessage = null;
        return true;
    }

    private static bool TryValidateSegments(
        string[] segments,
        out string? errorMessage)
    {
        foreach (var segment in segments)
        {
            if (string.IsNullOrEmpty(segment))
            {
                errorMessage = "Relative file path cannot contain empty path segments.";
                return false;
            }

            if (string.Equals(segment, ".", StringComparison.Ordinal)
                || string.Equals(segment, "..", StringComparison.Ordinal))
            {
                errorMessage = "Path traversal segments ('.' and '..') are not permitted.";
                return false;
            }

            if (segment.Any(static ch => _invalidFileNameChars.Contains(ch)))
            {
                errorMessage = "Relative file path segment contains invalid file name characters.";
                return false;
            }
        }

        errorMessage = null;
        return true;
    }

    private static string TrimTrailingDirectorySeparator(string path)
    {
        var root = Path.GetPathRoot(path);
        if (!string.IsNullOrEmpty(root)
            && string.Equals(path, root, StringComparison.OrdinalIgnoreCase))
        {
            return path;
        }

        return path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Segment has already been validated against traversal and invalid characters.")]
    private static string ResolveLeafPath(
        string parentDirectory,
        string leafSegment) =>
        Path.GetFullPath(Path.Combine(parentDirectory, leafSegment));

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Candidate path has already been confined under LocalRootDirectory.")]
    private static bool TryValidateLeafFile(
        string candidatePath,
        [NotNullWhen(true)] out FileInfo? fileInfo,
        out ClamAvFailureCode failureCode,
        out string? errorMessage)
    {
        var info = new FileInfo(candidatePath);
        if (info.LinkTarget is not null)
        {
            fileInfo = null;
            failureCode = ClamAvFailureCode.InvalidPath;
            errorMessage = "Symbolic links are not permitted.";
            return false;
        }

        if (!info.Exists)
        {
            return HandleMissingLeafFile(candidatePath, out fileInfo, out failureCode, out errorMessage);
        }

        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint)
            || info.Attributes.HasFlag(FileAttributes.Directory)
            || info.Attributes.HasFlag(FileAttributes.Device))
        {
            fileInfo = null;
            failureCode = ClamAvFailureCode.InvalidPath;
            errorMessage = "Target path must refer to a regular non-reparse-point file.";
            return false;
        }

        fileInfo = info;
        failureCode = ClamAvFailureCode.None;
        errorMessage = null;
        return true;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Candidate path has already been confined under LocalRootDirectory.")]
    private static bool HandleMissingLeafFile(
        string candidatePath,
        [NotNullWhen(true)] out FileInfo? fileInfo,
        out ClamAvFailureCode failureCode,
        out string? errorMessage)
    {
        fileInfo = null;
        var maybeDir = new DirectoryInfo(candidatePath);
        if (maybeDir.LinkTarget is not null
            || (maybeDir.Exists && maybeDir.Attributes.HasFlag(FileAttributes.ReparsePoint)))
        {
            failureCode = ClamAvFailureCode.InvalidPath;
            errorMessage = "Symbolic links and directory junctions are not permitted.";
            return false;
        }

        if (maybeDir.Exists)
        {
            failureCode = ClamAvFailureCode.InvalidPath;
            errorMessage = "Target path must refer to a regular file, not a directory.";
            return false;
        }

        failureCode = ClamAvFailureCode.FileNotFound;
        errorMessage = "Target file was not found.";
        return false;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Checks trusted LocalRootDirectory for existence and reparse points.")]
    private bool TryValidateRootDirectory(
        out ClamAvFailureCode failureCode,
        out string? errorMessage)
    {
        var rootInfo = new DirectoryInfo(_localRoot);
        if (rootInfo.LinkTarget is not null)
        {
            failureCode = ClamAvFailureCode.InvalidPath;
            errorMessage = "Configured LocalRootDirectory cannot be a symbolic link or reparse point.";
            return false;
        }

        if (!rootInfo.Exists)
        {
            failureCode = ClamAvFailureCode.FileNotFound;
            errorMessage = "Configured LocalRootDirectory does not exist.";
            return false;
        }

        if (rootInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            failureCode = ClamAvFailureCode.InvalidPath;
            errorMessage = "Configured LocalRootDirectory cannot be a symbolic link or reparse point.";
            return false;
        }

        failureCode = ClamAvFailureCode.None;
        errorMessage = null;
        return true;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification =
            "Each path segment is validated and checked against LocalRootDirectory containment and reparse points.")]
    private bool TryValidateIntermediateDirectories(
        string[] segments,
        out string parentDirectory,
        out ClamAvFailureCode failureCode,
        out string? errorMessage)
    {
        var currentPath = _localRoot;
        for (var i = 0; i < segments.Length - 1; i++)
        {
            currentPath = Path.Combine(currentPath, segments[i]);
            if (!IsWithinRootBoundary(currentPath))
            {
                parentDirectory = string.Empty;
                failureCode = ClamAvFailureCode.InvalidPath;
                errorMessage = "Intermediate directory escapes LocalRootDirectory.";
                return false;
            }

            var dirInfo = new DirectoryInfo(currentPath);
            if (dirInfo.LinkTarget is not null)
            {
                parentDirectory = string.Empty;
                failureCode = ClamAvFailureCode.InvalidPath;
                errorMessage = "Symbolic links and directory junctions are not permitted.";
                return false;
            }

            if (!dirInfo.Exists)
            {
                parentDirectory = string.Empty;
                failureCode = ClamAvFailureCode.FileNotFound;
                errorMessage = "Target directory does not exist.";
                return false;
            }

            if (dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                parentDirectory = string.Empty;
                failureCode = ClamAvFailureCode.InvalidPath;
                errorMessage = "Symbolic links and reparse points are not permitted.";
                return false;
            }
        }

        parentDirectory = currentPath;
        failureCode = ClamAvFailureCode.None;
        errorMessage = null;
        return true;
    }

    private bool IsWithinRootBoundary(string candidatePath)
    {
        var fullCandidate = Path.GetFullPath(candidatePath);
        var comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        return fullCandidate.StartsWith(_localRootWithSeparator, comparison);
    }

    private string BuildDaemonPath(
        string localFullPath,
        string[] segments)
    {
        if (_daemonRoot is null)
        {
            return localFullPath;
        }

        var relativeJoined = string.Join(_daemonSeparator, segments);
        return string.Equals(_daemonRoot, "/", StringComparison.Ordinal)
            ? "/" + relativeJoined
            : _daemonRoot + _daemonSeparator + relativeJoined;
    }
}
