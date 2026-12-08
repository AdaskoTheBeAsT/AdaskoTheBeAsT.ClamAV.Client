# ADR 0001: Out-of-Process `clamd` Client Architecture

- **Status:** Accepted
- **Date:** 2026-12-06

## Context

.NET services handling untrusted file uploads (staging pipelines, transfer gateways, background scanning workers) frequently need ClamAV signature scanning alongside or independent of other engines such as YARA-X.

Two integration models exist for ClamAV in .NET:

1. **In-process native P/Invoke (`libclamav`)**: loads ClamAV's C library and signature database directly into the .NET process.
2. **Out-of-process daemon protocol (`clamd`)**: communicates with a dedicated `clamd` process/container over TCP, TLS, or a Unix domain socket.

## Decision

`AdaskoTheBeAsT.ClamAV.Client` implements a standalone, MIT-licensed, out-of-process `clamd` client and explicitly does **not** bind `libclamav` in-process.

### Key Architectural Choices

1. **Licensing & Memory Isolation**:
   - `libclamav` is licensed under GPLv2, which constrains distribution for MIT-licensed libraries and closed-source services.
   - ClamAV's full CVD signature database consumes ~1–1.5 GB of RAM per loaded engine instance and takes tens of seconds to reload.
   - Isolating `clamd` in its own container/service keeps .NET workers lightweight, avoids GPL linking concerns, and shields the .NET runtime from native parser faults on malformed archives.

2. **NUL-Terminated (`z*`) Wire Protocol Over Multiple Transports**:
   - All commands use the `z*` prefix (`zINSTREAM\0`, `zSCAN <path>\0`, `zCONTSCAN <path>\0`, `zPING\0`, `zVERSION\0`, `zSTATS\0`) to eliminate newline ambiguity in file paths and multi-line responses.
   - Native transports support `Tcp`, `Tls` (including mTLS for sidecars/proxies such as Envoy/stunnel/nginx), and `UnixDomainSocket` (zero TCP overhead for colocated containers or pods).
   - `zINSTREAM` starts a concurrent full-duplex response reader alongside chunk streaming so early `INSTREAM size limit exceeded. ERROR\0` replies are reliably captured before TCP RST tears down the socket send/receive buffers.

3. **Opt-In Read-Only Shared Mount (`zSCAN` / `zCONTSCAN`)**:
   - Streaming large blobs over TCP incurs extra serialization and memory copying.
   - `ScanLocalFileAsync` is disabled by default (`LocalMount.Enabled = false`). When enabled against a `:ro` shared mount, `ClamAvLocalPathResolver` enforces strict root confinement, rejects traversal/ADS/control characters/symlinks/reparse points at every path segment, maps `LocalRootDirectory` to `DaemonRootDirectory`, and performs post-scan TOCTOU verification on `Clean` verdicts without ever downgrading `Infected`.

4. **Fail-Closed Structured Verdicts**:
   - Protocol responses normalize into `ClamAvScanVerdict` (`Clean`, `Infected`, `Incomplete`, `Failed`) and `ClamAvFailureCode`.
   - Multi-record replies (`zCONTSCAN` or multi-match output) enforce strict precedence: `Infected > Incomplete > Failed > Clean`.
   - Heuristic limit hits (`Heuristics.Limits.Exceeded*`) and encrypted content (`Heuristics.Encrypted*`) map to `Incomplete` with structured failure codes so callers can apply explicit policy rather than treating uninspected archives as `Clean`.

5. **Zero-Dependency Observability & Native AOT Readiness**:
   - Tracing and metrics emit directly via `System.Diagnostics.ActivitySource` and `System.Diagnostics.Metrics.Meter`.
   - All public contracts are registered in `ClamAvJsonSerializerContext` for trimming and Native AOT compatibility.

## Consequences

- Consumers can deploy `clamd` in any topology (shared remote service, sidecar over Unix socket, TLS-terminated proxy, or `:ro` volume-mounted worker) with no code changes beyond `ClamAvClientOptions`.
- Callers must keep `ClamAvClientOptions.MaximumFileBytes` aligned with `clamd.conf` (`StreamMaxLength`, `MaxFileSize`, `MaxScanSize`) to fail fast client-side while retaining daemon-side safety nets.
- Live integration testing requires a Linux Docker daemon and is opt-in via `CLAMAV_RUN_CONTAINER_TESTS=true`, using a deterministic `.hdb` database with `clamd --foreground` for fast, offline-safe verification.
