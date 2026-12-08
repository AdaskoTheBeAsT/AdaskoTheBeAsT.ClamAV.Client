namespace AdaskoTheBeAsT.ClamAV.Client;

internal readonly record struct ResolvedClamAvFile(
    string LocalFullPath,
    string DaemonPath,
    long Length,
    long LastWriteTimeUtcTicks);
