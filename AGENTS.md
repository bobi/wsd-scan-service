# AGENTS.md

This file provides guidance to AI coding agents when working with code in this repository.

## Build & Run

```bash
# Build
cargo build

# Release build
cargo build --release

# Test
cargo test

# Lint
cargo clippy --all-targets

# Run locally (development)
RUST_LOG=info,wsd_scan_service=debug cargo run

# Docker build
docker build -t wsdscanservice -f docker/Dockerfile .

# Docker Compose (production image)
docker-compose up

# Docker Compose (local build)
docker-compose -f docker/docker-compose-local.yaml up
```

Unit tests live inline in `#[cfg(test)] mod tests` within `src/`; integration tests live in `tests/`.

## Architecture

This is a Rust (`tokio` + `axum` + `reqwest` + `roxmltree`) implementation of the **WSD (Web Services for Devices) Scan Service** protocol — it makes scanners discoverable and operable over the network via WS-Discovery and SOAP 1.2 / MTOM over HTTP.

### Module Responsibilities

| Module | Role |
|---|---|
| **`src/main.rs`** | Entry point; loads config, wires services, handles graceful `SIGINT`/`SIGTERM` shutdown |
| **`src/config.rs`** | Layered config via `clap` + `figment` (`config.toml` → `WSD_*` env → CLI flags), validation, host IP resolution |
| **`src/models.rs`** | Shared domain structs (`Device`, `InputSource`, `ScanTicket`, `ScanJob`, `Subscription`) and traits (`WsdDeviceClient`, `ScanExecutor`, `DeviceHandler`, `ScanJobStarter`, `DirectScanJobStarter`) |
| **`src/wsd.rs`** | Centralized WSD/SOAP/WS-Discovery protocol namespaces, actions, and multicast constants |
| **`src/soap/`** | SOAP 1.2 + WS-Addressing (August 2004) envelopes, `SoapHttpClient`, and `multipart/related` MTOM/XOP parser |
| **`src/discovery/`** | WS-Discovery over UDP multicast (`239.255.255.250:3702` / `[ff02::c]:3702`), deduplication, Probe publisher, Hello/Bye/ProbeMatches/ResolveMatches parsing |
| **`src/mfnp/`** | Optional Canon MFNP UDP (`8610`) push-scan client: discovery, registration, button polling, ACK, keepalive, and profile-to-button mapping |
| **`src/scanner/`** | WS-Transfer, WS-Eventing, WSD Scan, `axum` HTTP callback endpoint, SANE `scanimage` wrapper, `ImageConverterService`, and `ProcessRunner` |
| **`src/host/`** | `DeviceRepository`, `DeviceRemovalTracker`, `DeviceManager`, `SubscriptionRenewService`, `ScanJobManager`, and `file_utils` |

### Key Design Patterns

**Configuration** — layered via `figment` + `clap`: `config.toml` (path via `-c`/`--config` or `WSD_CONFIG`) → `WSD_*` environment variables (`__` splits nested tables, e.g. `WSD_SANE__ENABLED=false`) → CLI flags (`--ip`, `--port`, `--output-dir`, `--endpoint`), with strict unknown-field checking. A volume-mounted `/app/config.toml` is the production configuration mechanism.

**Protocol Stack** — WS-Discovery runs over raw UDP multicast (port 3702, RAII multicast leave + close on drop); the scan service uses SOAP 1.2 + WS-Addressing (August 2004) + MTOM/XOP over `reqwest` and an `axum` callback endpoint.

### Docker Deployment Notes

- Multi-stage build: `rust:1-alpine` -> `alpine:3.25.1` with `gphoto2`, `sane-backends`, `imagemagick`, `bash`
- Runs as non-root user `wsdscan` (UID 1000)
- Requires **host networking** (`network_mode: host`) for WS-Discovery multicast to work
- Scan output volume: `/app/scans`
- CI publishes to `ghcr.io/bobi/wsd-scan-service` on pushes to `main`/`master`
