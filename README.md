# AdaskoTheBeAsT.ClamAV.Client

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

High-performance, security-hardened .NET client for ClamAV `clamd` targeting **.NET 10** and **.NET 11**.

## Features

- **Multiple native `clamd` transports** using the NUL-terminated (`z*`) wire protocol:
  - **TCP** (`ClamAvTransportMode.Tcp`, default port `3310`)
  - **TLS / mTLS** (`ClamAvTransportMode.Tls`, supporting SNI `TargetHost`, client certificates, revocation checking, and custom server certificate pinning)
  - **Unix Domain Sockets** (`ClamAvTransportMode.UnixDomainSocket`, e.g. `/run/clamav/clamd.ctl`)
- **Multiple scan modes**:
  - **Streaming (`zINSTREAM`)** via `ScanBytesAsync` and `ScanStreamAsync` with big-endian chunk framing, strict `MaximumFileBytes` and `expectedLength` enforcement, and full-duplex concurrent response reading so `INSTREAM size limit exceeded` errors are captured even if `clamd` closes the socket with TCP RST.
  - **Opt-in read-only local mount (`zSCAN` / `zCONTSCAN`)** via `ScanLocalFileAsync` with strict root-directory jailing, traversal/ADS/control-character rejection, symlink/reparse-point blocking, container path remapping (`LocalRootDirectory` -> `DaemonRootDirectory`), and post-scan TOCTOU verification.
- **Operational commands & health checks**:
  - `PingAsync` (`zPING`), `GetVersionAsync` (`zVERSION` with `TimeProvider`-backed caching), `GetStatsAsync` (`zSTATS`), `ReloadAsync` (`zRELOAD` with version-cache invalidation), `CheckHealthAsync`, and ASP.NET Core `ClamAvHealthCheck` (`IHealthCheck`).
- **Fail-closed structured verdicts**:
  - Normalized `ClamAvScanVerdict` (`Clean`, `Infected`, `Incomplete`, `Failed`) and `ClamAvFailureCode` with strict precedence `Infected > Incomplete > Failed > Clean`.
  - Distinguishes `Heuristics.Limits.Exceeded*` (`HeuristicsLimitsExceeded`) and `Heuristics.Encrypted*` (`EncryptedContent`) as `Incomplete` rather than `Clean` or generic malware.
- **Zero-dependency observability & AOT support**:
  - Standard `System.Diagnostics.ActivitySource` (`AdaskoTheBeAsT.ClamAV.Client`) and `System.Diagnostics.Metrics.Meter` (`AdaskoTheBeAsT.ClamAV.Client`) without taking any OpenTelemetry package dependency.
  - Source-generated `ClamAvJsonSerializerContext` for trimming and Native AOT compatibility.
  - First-class DI extensions (`AddClamAvClient`, `AddKeyedClamAvClient`) with `ValidateOnStart()`.

## Quick Start

### Register with Dependency Injection

```csharp
using AdaskoTheBeAsT.ClamAV.Client;

builder.Services.AddClamAvClient(options =>
{
    options.TransportMode = ClamAvTransportMode.Tcp;
    options.Host = "clamd";
    options.Port = 3310;
    options.MaximumFileBytes = 25L * 1024 * 1024;
    options.IncludeVersionInResults = true;
});

builder.Services.AddHealthChecks()
    .AddCheck<ClamAvHealthCheck>("clamav");
```

Or bind from `IConfiguration` (`ClamAv` section by default):

```csharp
builder.Services.AddClamAvClient(builder.Configuration);
```

Keyed clients for multiple `clamd` endpoints:

```csharp
builder.Services.AddKeyedClamAvClient("primary", builder.Configuration, "ClamAv:Primary");
builder.Services.AddKeyedClamAvClient("secondary", builder.Configuration, "ClamAv:Secondary");
```

### Stream Scanning (`zINSTREAM`)

```csharp
await using var stream = File.OpenRead(path);
var result = await clamAvClient.ScanStreamAsync(
    stream,
    expectedLength: stream.Length,
    cancellationToken);

switch (result.Verdict)
{
    case ClamAvScanVerdict.Clean:
        // Safe to promote
        break;
    case ClamAvScanVerdict.Infected:
        // Quarantine; inspect result.Findings / result.PrimarySignatureName
        break;
    case ClamAvScanVerdict.Incomplete:
        // Fail closed (PayloadTooLarge, LengthMismatch, HeuristicsLimitsExceeded, EncryptedContent)
        break;
    case ClamAvScanVerdict.Failed:
        // Transient or protocol fault (DaemonUnavailable, ScanTimeout, AuthenticationFailed, ProtocolError)
        break;
}
```

### Opt-in Read-Only Shared Mount Scanning (`zSCAN` / `zCONTSCAN`)

Mount the shared staging volume read-only (`:ro`) into the `clamd` container and configure root mapping:

```csharp
builder.Services.AddClamAvClient(options =>
{
    options.TransportMode = ClamAvTransportMode.UnixDomainSocket;
    options.UnixSocketPath = "/run/clamav/clamd.ctl";
    options.LocalMount.Enabled = true;
    options.LocalMount.LocalRootDirectory = "/var/staging";
    options.LocalMount.DaemonRootDirectory = "/mnt/staging";
    options.LocalMount.UseContScan = false; // true to use zCONTSCAN
});

var result = await clamAvClient.ScanLocalFileAsync(
    "uploads/2026/sample.bin",
    expectedLength: expectedSize,
    cancellationToken);
```

### TLS / mTLS Transport

```csharp
builder.Services.AddClamAvClient(options =>
{
    options.TransportMode = ClamAvTransportMode.Tls;
    options.Host = "clamd-proxy.internal";
    options.Port = 3311;
    options.Tls.TargetHost = "clamd-proxy.internal";
    options.Tls.ClientCertificate = clientCertificate;
});
```

### OpenTelemetry Registration

```csharp
builder.Services.AddOpenTelemetry()
    .WithTracing(tracing => tracing.AddSource(ClamAvTelemetry.ActivitySourceName))
    .WithMetrics(metrics => metrics.AddMeter(ClamAvTelemetry.MeterName));
```

## Running ClamAV (`clamd`) Containers

### How Virus Definition Refreshes Work

ClamAV separates downloading definitions (`freshclam`) from loading them into memory (`clamd`):

1. **`freshclam` checks & patches**: Queries `current.cvd.clamav.net` DNS TXT records, downloads incremental `.cdiff` patches (or full `main.cvd` / `daily.cvd` / `bytecode.cvd` files) into `/var/lib/clamav`, verifies signatures, tests the database (`TestDatabases yes`), and atomically replaces the files on disk.
2. **`clamd` reloads definitions**:
   - **Immediate reload**: `freshclam` sends `RELOAD` to `clamd` via `NotifyClamd`.
   - **Periodic check**: `clamd` checks `/var/lib/clamav` timestamps every `SelfCheck` seconds (default `600`) and reloads automatically when files change (including custom `.hdb` / `.hsb` / `.ndb` / `.ldb` files).
3. **Reload memory spike (`ConcurrentDatabaseReload`)**:
   - With `ConcurrentDatabaseReload yes` (default), `clamd` builds the new signature engine in memory before swapping pointers, giving zero scan downtime while briefly doubling RAM usage (~2.5-3.0 GB instead of ~1.2-1.5 GB).
   - With `ConcurrentDatabaseReload no`, scans pause briefly during reload instead of doubling RAM.
4. **Client visibility**: `ClamAvClient` parses `zVERSION` into `ClamAvVersionInfo.SignatureDatabaseVersion` and `SignatureDatabaseTimestampUtc` and caches it for `VersionCacheDuration` (default 5 minutes). After a `clamd` reload, the next cache expiration, `GetVersionAsync(forceRefresh: true)`, or `ClamAvHealthCheck` probe reflects the new database version.

### Development Setup (Docker Compose)

Always mount a persistent named volume on `/var/lib/clamav` even in local development. Without it, every container recreate re-downloads ~300 MB of `.cvd` files and can trigger temporary Cloudflare rate-limiting on `database.clamav.net`.

```yaml
services:
  clamd:
    image: clamav/clamav:1.4
    ports:
      - "127.0.0.1:3310:3310"
    environment:
      # Official image automatically runs freshclamd unless CLAMAV_NO_FRESHCLAMD=true
      FRESHCLAM_CHECKS: "4"
      # Align clamd limits with ClamAvClientOptions.MaximumFileBytes
      CLAMD_CONF_StreamMaxLength: "25M"
      CLAMD_CONF_MaxFileSize: "25M"
      CLAMD_CONF_MaxScanSize: "100M"
      CLAMD_CONF_AlertExceedsMax: "yes"
      CLAMD_CONF_AlertEncrypted: "yes"
      CLAMD_CONF_ConcurrentDatabaseReload: "yes"
    volumes:
      # Persist CVD/CLD signature databases across restarts
      - clamav-db:/var/lib/clamav
      # Optional: shared read-only staging mount for ScanLocalFileAsync (zSCAN / zCONTSCAN)
      - ./staging:/mnt/staging:ro
      # Optional: shared socket directory for ClamAvTransportMode.UnixDomainSocket
      - clamav-socket:/run/clamav
    healthcheck:
      test: ["CMD", "clamdcheck.sh"]
      interval: 30s
      timeout: 10s
      retries: 5
      start_period: 120s
    mem_limit: 3g

volumes:
  clamav-db:
  clamav-socket:
```

> **Fast offline dev/CI startup:** For automated tests or offline development where full official CVD signatures are unnecessary, pass `command: ["--foreground"]` (the official `/init` entrypoint launches `clamd` directly without running `freshclam`) and mount a small custom `.hdb` file into `/var/lib/clamav`. The daemon starts in ~1-2 seconds using ~15 MB RAM.

### Production Setup

1. **Avoid CDN rate limits across replicas (Private Mirror)**:
   - Never point a fleet of `clamd` replicas directly at `database.clamav.net`.
   - Run a single scheduled updater/mirror (for example Cisco's `cvdupdate` container served behind an internal HTTP endpoint such as nginx or blob storage) and configure every `clamd` replica to pull from it:
     ```yaml
     environment:
       FRESHCLAM_CHECKS: "24"
       FRESHCLAM_CONF_PrivateMirror: "http://clamav-mirror.internal"
       FRESHCLAM_CONF_ScriptedUpdates: "no"
     ```
   - Alternatively, mount a shared read-only signature PVC/volume populated by a single CronJob/sidecar running `freshclam` (set `CLAMAV_NO_FRESHCLAMD=true` on `clamd` pods and rely on `CLAMD_CONF_SelfCheck=300`).
2. **Volume & permissions checklist**:
   - `/var/lib/clamav`: persistent volume writable by the `clamav` user (UID/GID `100`/`101` in `clamav/clamav:1.4`) when running built-in `freshclamd`, or `:ro` when populated externally by a separate updater container.
   - `/mnt/staging` (only if using `ScanLocalFileAsync`): mount **read-only (`:ro`)** in the `clamd` container so `clamd` can never modify staged payloads; map `LocalMount.LocalRootDirectory` (app view) to `LocalMount.DaemonRootDirectory` (`/mnt/staging`).
   - `/run/clamav` (only if using `ClamAvTransportMode.UnixDomainSocket` with a colocated sidecar/pod): share an `emptyDir` / named volume between the worker and `clamd` containers and point `UnixSocketPath` at `/run/clamav/clamd.sock` (or `/run/clamav/clamd.ctl` depending on `LocalSocket` in `clamd.conf`).
3. **Memory, concurrency, and limits alignment**:
   - Budget **~3 GiB memory** per `clamd` container with `ConcurrentDatabaseReload yes` (or ~1.6-2 GiB with `ConcurrentDatabaseReload no` if brief reload pauses are acceptable).
   - Keep `ClamAvClientOptions.MaximumFileBytes` equal to or lower than `CLAMD_CONF_StreamMaxLength` and `CLAMD_CONF_MaxFileSize`.
   - Enable `CLAMD_CONF_AlertExceedsMax=yes` and `CLAMD_CONF_AlertEncrypted=yes` so `clamd` emits `Heuristics.Limits.Exceeded*` and `Heuristics.Encrypted*`, which `AdaskoTheBeAsT.ClamAV.Client` maps fail-closed to `ClamAvScanVerdict.Incomplete`.
4. **Network isolation**:
   - `clamd` has no built-in authentication or TLS. Keep TCP port `3310` strictly on a private pod/service network, use a colocated **Unix domain socket**, or front `clamd` with a TLS/mTLS proxy (Envoy, stunnel, nginx stream) and connect via `ClamAvTransportMode.Tls`.

### Using `freshclam` or `cvdupdate` with `AdaskoTheBeAsT.ClamAV.Client`

`clamd` does **not** accept signature database uploads over TCP or Unix sockets, and `database.clamav.net` sits behind Cloudflare and blocks generic `HttpClient` downloads (HTTP 403 / IP rate-limit bans). Because `freshclam` is GPLv2 C and `cvdupdate` is a Python CLI, `AdaskoTheBeAsT.ClamAV.Client` stays MIT-licensed pure C# and talks to `clamd` while letting `freshclam` or `cvdupdate` fetch definitions.

Choose one of these three patterns depending on your deployment:

1. **Multi-replica / Kubernetes (recommended): `cvdupdate` Private Mirror + built-in `freshclam`**
   - No update code is needed in your .NET app beyond freshness monitoring.
   - Run a single scheduled `cvdupdate` container/CronJob (`cvd update`) that publishes `main.cvd`, `daily.cvd`, `bytecode.cvd`, and `.cdiff` files to an internal HTTP endpoint (nginx, Azure Blob, or S3).
   - Point every `clamd` replica at that mirror using `FRESHCLAM_CONF_PrivateMirror` and `FRESHCLAM_CONF_ScriptedUpdates=no`.
   - `freshclam` inside each `clamd` container pulls from your mirror and automatically signals its local `clamd` to reload.
   - In .NET, use `GetVersionAsync()` (or `ClamAvHealthCheck`) to verify and alert on stale definitions:

   ```csharp
   var version = await clamAvClient.GetVersionAsync(cancellationToken: cancellationToken);
   if (version.SignatureDatabaseTimestampUtc is { } dbTimestamp
       && DateTimeOffset.UtcNow - dbTimestamp > TimeSpan.FromHours(48))
   {
       logger.LogWarning(
           "ClamAV signature database {DbVersion} is stale (last updated {TimestampUtc:O}).",
           version.SignatureDatabaseVersion,
           dbTimestamp);
   }
   ```

2. **External shared volume updater (`freshclam` / `cvdupdate` / Blob sync / custom `.hdb`) + `ReloadAsync()`**
   - Use this when `clamd` runs without `freshclam` (`CLAMAV_NO_FRESHCLAMD=true`, `/var/lib/clamav` mounted `:ro` in `clamd` and `:rw` in the updater) or when distributing custom `.hdb` / `.hsb` / `.ndb` / `.ldb` signatures from your app.
   - Write each new or updated signature file to a temp file in the same directory and **atomically rename** it (`File.Move(tempPath, finalPath, overwrite: true)`) so `clamd` never reads a partial file.
   - Call `ReloadAsync()` (which sends `zRELOAD\0` and invalidates the client's cached `GetVersionAsync` metadata). When multiple `clamd` replicas sit behind a load balancer, call `ReloadAsync()` against each instance's **direct endpoint** because a load-balanced `zRELOAD` only reaches one replica.
   - Because `zRELOAD` is asynchronous (`clamd` replies `RELOADING` immediately and swaps engines in the background), poll `GetVersionAsync(forceRefresh: true)` if you need confirmation that the new DB version is active:

   ```csharp
   // Example: atomically publish a custom .hdb or synced .cvd file to the shared volume, then reload clamd
   var tempPath = Path.Combine(sharedDbDir, $"custom-{Guid.NewGuid():N}.tmp");
   var finalPath = Path.Combine(sharedDbDir, "custom.hdb");
   await File.WriteAllTextAsync(tempPath, hdbContent, Encoding.ASCII, cancellationToken);
   File.Move(tempPath, finalPath, overwrite: true);

   await clamAvClient.ReloadAsync(cancellationToken);
   var refreshedVersion = await clamAvClient.GetVersionAsync(forceRefresh: true, cancellationToken);
   ```

3. **Invoking `freshclam` or `cvdupdate` (`cvd`) CLI from a .NET worker (`BackgroundService`)**
   - If your updater host/container has `freshclam` or `cvdupdate` (`cvd`) installed alongside .NET, run it as an external process with fixed arguments (`UseShellExecute = false`), check exit code `0`, and then trigger `ReloadAsync()` if `freshclam.conf` does not already notify `clamd`:

   ```csharp
   using var process = new Process
   {
       StartInfo = new ProcessStartInfo
       {
           FileName = "freshclam", // or "cvd" with ArgumentList { "update" }
           UseShellExecute = false,
           RedirectStandardOutput = true,
           RedirectStandardError = true,
       },
   };
   process.StartInfo.ArgumentList.Add("--config-file=/etc/clamav/freshclam.conf");
   process.StartInfo.ArgumentList.Add("--stdout");

   process.Start();
   await process.WaitForExitAsync(cancellationToken);
   if (process.ExitCode != 0)
   {
       var stderr = await process.StandardError.ReadToEndAsync(cancellationToken);
       throw new InvalidOperationException($"freshclam failed (exit {process.ExitCode}): {stderr}");
   }

   // Needed when running in a separate container/process without NotifyClamd
   await clamAvClient.ReloadAsync(cancellationToken);
   ```

   > **Operational caution:** Keep `ReloadAsync()` restricted to trusted updater/admin paths. Because `clamd` temporarily holds both the old and new signature engines in memory while swapping (`ConcurrentDatabaseReload yes`), exposing reload to untrusted callers can be abused for CPU and memory exhaustion.

## Security Guarantees

1. **Out-of-process MIT boundary**: Communicates exclusively with `clamd` over sockets; never loads `libclamav` (GPLv2) in-process.
2. **Fail-closed protocol parsing**: Unrecognized responses, missing NUL terminators, truncated frames, oversized replies, and daemon/network faults never produce `Clean`.
3. **Verdict precedence**: Multi-line / multi-record responses always resolve as `Infected > Incomplete > Failed > Clean`.
4. **Local mount confinement**: `ScanLocalFileAsync` rejects rooted paths, `.`/`..` traversal, drive prefixes/ADS (`:`), control characters, directories, symbolic links, and reparse points across the root, every intermediate directory, and the leaf file.
5. **TOCTOU detection**: Clean local-mount scans re-verify file existence, non-reparse-point status, byte length, and last-write timestamp; mutations fail closed as `Incomplete / LengthMismatch`, while `Infected` verdicts are never downgraded.

## Building & Testing

```powershell
# Format code (required before committing)
.\format.ps1

# Clean build (net10.0 + net11.0, TreatWarningsAsErrors=true)
dotnet build AdaskoTheBeAsT.ClamAV.Client.slnx --no-incremental

# Run unit tests (includes live loopback TCP, TLS/mTLS, and Unix socket tests)
dotnet test --solution AdaskoTheBeAsT.ClamAV.Client.slnx

# Run live Testcontainers integration tests against clamav/clamav:1.4 (requires Linux Docker)
$env:CLAMAV_RUN_CONTAINER_TESTS = 'true'
dotnet test --project test/integ/AdaskoTheBeAsT.ClamAV.Client.IntegrationTest/AdaskoTheBeAsT.ClamAV.Client.IntegrationTest.csproj
```

## Architecture Decisions

- [ADR 0001: Out-of-Process `clamd` Client Architecture](docs/adr/0001-out-of-process-clamd-client-architecture.md)
