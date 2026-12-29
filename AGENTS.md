# AGENTS.md

This file provides guidance to AI coding agents when working with code in this repository.

## Build & Run

```bash
# Build
dotnet build WsdScanService.sln

# Test
dotnet test WsdScanService.sln

# Test with coverage (excludes boilerplate and DTOs)
dotnet test WsdScanService.sln --collect:"XPlat Code Coverage" --settings WsdScanService.Tests/coverlet.runsettings

# Run locally (development)
dotnet run --project WsdScanService.Host/WsdScanService.Host.csproj

# Docker build
docker build -t wsdscanservice -f docker/Dockerfile .

# Docker Compose (production image)
docker-compose up

# Docker Compose (local build)
docker-compose -f docker/docker-compose-local.yaml up
```

Tests live in `WsdScanService.Tests` (xUnit).

## Architecture

This is a .NET 11.0 implementation of the **WSD (Web Services for Devices) Scan Service** protocol — it makes scanners discoverable and operable over the network via WS-Discovery and SOAP 1.2 / MTOM over HTTP.

### Project Responsibilities

| Project | Role |
|---|---|
| **Host** | Entry point; hosts all services; manages devices and scan jobs |
| **Scanner** | WSD Scan protocol via lightweight SOAP 1.2 / MTOM (`HttpClient` + Minimal API); wraps SANE scanner backends |
| **Discovery** | WS-Discovery over UDP multicast; handles Hello/Bye/Probe/Resolve messages |
| **Contracts** | Shared interfaces (`IWsScanner`, `IDeviceManager`, `IScanJobManager`) and entities |
| **Common** | Configuration models (`ScanServiceConfiguration`, `ScanProfile`, `SaneConfiguration`), DI extensions, XML utils |

### Key Design Patterns

**DI Registration** — each project exposes an extension method registered in `Program.cs`:
- `AddHostServices()`, `AddScannerServices()`, `AddWsdDiscoveryServices()`

**Background (Hosted) Services** — the majority of work happens in long-running `IHostedService` implementations:
- Host: `DeviceManager`, `ScanJobManager`, `SubscriptionRenewService`, `HostIpResolverService`, `DeviceRemovalTracker`
- Scanner: `SaneScanner` (SANE backend integration)
- Discovery: `UdpListener`, `UdpPublisher`, `UdpClient`, `UdpMessagesProcessor`

**Protocol Stack** — WS-Discovery runs over raw UDP (port 3702, multicast); the scan service uses SOAP 1.2 + WS-Addressing (August 2004) + MTOM/XOP over `HttpClient` and an ASP.NET Core Minimal API callback endpoint.

**Configuration** — options bound from `appsettings.json` under `"WsdScanService"` section, overridable via environment variables with prefix `WS_SCAN_`. A volume-mounted `/app/custom-settings.json` is the production override mechanism.

### Docker Deployment Notes

- Base image: `mcr.microsoft.com/dotnet/aspnet:11.0-alpine` with `gphoto2`, `sane-backends`, `imagemagick`
- Runs as non-root user `wsdscan` (UID 1000)
- Requires **host networking** (`network_mode: host`) for WS-Discovery multicast to work
- Scan output volume: `/app/scans`
- CI publishes to `ghcr.io/bobi/wsdscanservice` on pushes to `main`/`master`
