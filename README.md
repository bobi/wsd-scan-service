# WsdScanService

A lightweight Rust implementation of a **WSD (Web Services for Devices) Scan Service** client/receiver. It discovers WSD-capable scanners on the local network via WS-Discovery, registers scan profiles on the scanner panel via WS-Eventing, receives push scan requests over SOAP 1.2 / HTTP (or Canon MFNP UDP push-scan), retrieves images via WSD Scan (MTOM/XOP) or SANE (`scanimage`), and optionally runs image post-processing converters (e.g. ImageMagick / `scripts/autocrop.sh`).

## Workspace Structure

The repository is organized as a 4-crate Cargo workspace:

- `crates/wsd-scan` — WSD Scan client library (SOAP 1.2, MTOM/XOP, WS-Transfer, WS-Eventing, WSD Scan with in-memory & file image retrieval, plus optional `discovery` and `callback` features).
- `crates/canon-mfnp` — Canon MFNP (UDP `8610`) push-scan client library (binary codec, registration, button polling, ACK, active-scan keepalive).
- `crates/sane-scan` — SANE `scanimage` wrapper (flatbed & ADF batch scanning) and cross-platform `process-wrap` runner with RAII temp guards.
- `crates/wsd-scan-service` — Daemon binary wiring config, host device/job/subscription managers, image converters, and the client crates.

## Building & Running

### Local Development

```bash
# Build entire workspace
cargo build --workspace

# Build release daemon binary
cargo build --release -p wsd-scan-service

# Run all workspace tests
cargo test --workspace

# Run with a config file
RUST_LOG=info,wsd_scan_service=debug cargo run -- --config docker/config.toml
```

### Docker

```bash
# Build image
docker build -t wsdscanservice -f docker/Dockerfile .

# Run with Docker Compose
docker-compose -f docker/docker-compose.yaml up

# Local build with Docker Compose
docker-compose -f docker/docker-compose-local.yaml up
```

> **Note:** `network_mode: host` is required so UDP multicast (WS-Discovery on port `3702`) works on the LAN.

## Configuration

Configuration is layered via `figment` + `clap` (higher priority overrides lower):
1. `config.toml` (override path with `-c/--config <path>` or `WSD_CONFIG`) — see [docker/config.toml](docker/config.toml)
2. Environment variables prefixed with `WSD_` (use `__` for nested tables, e.g. `WSD_OUTPUT_DIR=/app/scans`, `WSD_MENU=mfnp`, `WSD_BACKEND=wsd`, `WSD_DISCOVERY__IPV6=true`)
3. CLI flags (`--ip`, `--port`, `--output-dir`, `--endpoint`; run `cargo run -- --help` for full usage)
