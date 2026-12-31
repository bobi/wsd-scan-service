# AGENTS.md

This file provides guidance to AI coding agents when working with code in this repository.

## Build & Run

```bash
# Build workspace
cargo build --workspace

# Release build (daemon binary)
cargo build --release -p wsd-scan-service

# Test entire workspace
cargo test --workspace

# Test wsd-scan without optional features
cargo test -p wsd-scan --no-default-features

# Lint
cargo clippy --workspace --all-targets -- -D warnings

# Run locally (development)
RUST_LOG=info,wsd_scan_service=debug,wsd_scan=debug,canon_mfnp=debug,sane_scan=debug cargo run

# Docker build
docker build -t wsdscanservice -f docker/Dockerfile .

# Docker Compose (production image)
docker-compose up

# Docker Compose (local build)
docker-compose -f docker/docker-compose-local.yaml up
```

Unit tests live inline in `#[cfg(test)] mod tests` within each crate's `src/`; integration tests live in each crate's `tests/`.

## Architecture

This is a 4-crate Rust Cargo workspace (`tokio` + `axum` + `reqwest` + `roxmltree`) implementing the **WSD (Web Services for Devices) Scan Service** protocol, optional **Canon MFNP** UDP push-scan, and **SANE (`scanimage`)** scanning.

### Workspace Crates

| Crate | Role |
|---|---|
| **`crates/wsd-scan`** | Reusable WSD client library: `WsdClient` facade, shared domain types (`types.rs`), protocol constants (`wsd.rs`), SOAP 1.2 / WS-Addressing / MTOM (`soap/`), WS-Transfer (`transfer.rs`), WS-Eventing (`eventing/`), WSD Scan (`scan.rs` with in-memory `retrieve_image_bytes` and file-based `retrieve_image_to_file`/`retrieve_image_to_temp`), optional WS-Discovery (`discovery/`, feature `discovery`), and optional `axum` HTTP callback router (`callback.rs`, feature `callback`) |
| **`crates/canon-mfnp`** | Reusable Canon MFNP UDP (`8610`) push-scan client library: binary packet codec (`protocol.rs`), discovery, registration, button polling, ACK, active-scan keepalive, and `ButtonEventHandler` callback interface (`lib.rs`) |
| **`crates/sane-scan`** | Reusable SANE `scanimage` wrapper (`scanner.rs` with `SaneOptions`, single & batch ADF scanning, expiration loop), cross-platform `process-wrap` process runner (`process.rs`), and RAII temp file/dir guards (`temp_guard.rs`) |
| **`crates/wsd-scan-service`** | Daemon binary wiring the libraries together: CLI & layered config (`config.rs`), `ImageConverterService` (`converter.rs`), `WsScanner` & `SaneScannerBackend` (`backend.rs`), Canon MFNP button-to-profile mapping (`mfnp_mapping.rs`), and host managers (`host/`: `DeviceRepository`, `DeviceRemovalTracker`, `DeviceManager`, `SubscriptionRenewService`, `ScanJobManager`, `file_utils`) |

### Key Design Patterns

**Configuration** — layered via `figment` + `clap`: `config.toml` (path via `-c`/`--config` or `WSD_CONFIG`) → `WSD_*` environment variables (`__` splits nested tables, e.g. `WSD_MENU=mfnp`, `WSD_BACKEND=wsd`, `WSD_DISCOVERY__IPV6=true`) → CLI flags (`--ip`, `--port`, `--output-dir`, `--endpoint`), with strict unknown-field checking. A volume-mounted `/app/config.toml` is the production configuration mechanism.

**Protocol Stack** — WS-Discovery runs over raw UDP multicast (port 3702, RAII multicast leave + close on drop); the scan service uses SOAP 1.2 + WS-Addressing (August 2004) + MTOM/XOP over `reqwest` and an `axum` callback endpoint.

### Docker Deployment Notes

- Multi-stage build: `rust:1-alpine` -> `alpine:3.25.1` with `gphoto2`, `sane-backends`, `imagemagick`, `bash`
- Runs as non-root user `wsdscan` (UID 1000)
- Requires **host networking** (`network_mode: host`) for WS-Discovery multicast to work
- Scan output volume: `/app/scans`
- CI publishes to `ghcr.io/bobi/wsd-scan-service` on pushes to `main`/`master`
