using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Protocol command used to submit payload data to <c>clamd</c>.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<ClamAvScanMode>))]
public enum ClamAvScanMode
{
    /// <summary>Streams payload chunks over the connection using <c>zINSTREAM</c>.</summary>
    InStream = 0,

    /// <summary>Scans a confined local/shared-mount regular file using <c>zSCAN</c>.</summary>
    LocalMountScan = 1,

    /// <summary>Scans a confined local/shared-mount regular file continuing past the first finding using <c>zCONTSCAN</c>.</summary>
    LocalMountContScan = 2,
}
