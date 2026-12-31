use std::collections::HashMap;
use std::net::{IpAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::Parser;
use figment::providers::{Env, Format, Serialized, Toml};
use figment::{Figment, Provider};
use sane_scan::SaneOptions;
use serde::{Deserialize, Serialize};
use wsd_scan::EventingConfig;

pub const DEFAULT_CONFIG_PATH: &str = "config.toml";
pub const DEFAULT_PORT: u16 = 5000;
pub const DEFAULT_ENDPOINT: &str = "/wsd/scan";
pub const DEFAULT_SUBSCRIPTION_TTL: u64 = 300;
pub const DEFAULT_REMOVAL_GRACE_MS: u64 = 10_000;
pub const DEFAULT_RENEW_CHECK_INTERVAL: u64 = 10;
pub const DEFAULT_RENEW_THRESHOLD: u64 = 60;
pub const DEFAULT_TIMEOUT_SECS: u64 = 180;
pub const DEFAULT_MFNP_PORT: u16 = canon_mfnp::DEFAULT_MFNP_PORT;
pub const DEFAULT_MFNP_POLL_INTERVAL_MS: u64 = canon_mfnp::DEFAULT_MFNP_POLL_INTERVAL_MS;
pub const DEFAULT_MFNP_TIMEOUT_MS: u64 = canon_mfnp::DEFAULT_MFNP_TIMEOUT_MS;
pub const MFNP_MAX_NAME_LEN: usize = canon_mfnp::MFNP_MAX_NAME_LEN;
const IP_PROBE_ADDR: &str = "8.8.8.8:80";
const IPV6_PROBE_ADDR: &str = "[2001:4860:4860::8888]:80";

/// CLI arguments and top-level environment overrides parsed via `clap`.
/// Any config key can also be overridden via `WSD_*` env vars (using `__` for nested tables,
/// e.g. `WSD_MENU=mfnp`, `WSD_BACKEND=wsd`, `WSD_DISCOVERY__IPV6=true`).
#[derive(Debug, Clone, Parser, Serialize)]
#[command(
    name = "wsd-scan-service",
    version,
    about = "WSD (Web Services for Devices) Scan Service daemon"
)]
pub struct CliArgs {
    /// Path to TOML configuration file
    #[arg(short, long, env = "WSD_CONFIG", default_value = DEFAULT_CONFIG_PATH)]
    #[serde(skip)]
    pub config: PathBuf,

    /// Host IP advertised to scanners (auto-detected if omitted)
    #[arg(long, env = "WSD_IP")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,

    /// HTTP callback port
    #[arg(long, env = "WSD_PORT")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,

    /// Directory where scanned images are saved
    #[arg(long, env = "WSD_OUTPUT_DIR")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,

    /// HTTP callback endpoint path
    #[arg(long, env = "WSD_ENDPOINT")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            config: PathBuf::from(DEFAULT_CONFIG_PATH),
            ip: None,
            port: None,
            output_dir: None,
            endpoint: None,
        }
    }
}

/// Which scanner panel menu / push-scan trigger protocol(s) are enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MenuMode {
    #[default]
    Wsd,
    Mfnp,
    Both,
}

/// Image acquisition backend used to pull scanned pages from the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanBackend {
    #[default]
    Wsd,
    Sane,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    #[serde(default)]
    pub ip: String,

    #[serde(default = "default_port")]
    pub port: u16,

    #[serde(default)]
    pub output_dir: String,

    #[serde(default = "default_endpoint")]
    pub endpoint: String,

    /// Scanner panel menu / trigger protocol(s): `"wsd"`, `"mfnp"`, or `"both"`.
    #[serde(default)]
    pub menu: MenuMode,

    /// Default scan image backend for profiles that do not set `backend`: `"wsd"` or `"sane"`.
    #[serde(default)]
    pub backend: ScanBackend,

    #[serde(default = "default_subscription_ttl")]
    pub subscription_ttl: u64,

    #[serde(default = "default_removal_grace_ms")]
    pub removal_grace_ms: u64,

    #[serde(default = "default_renew_check_interval")]
    pub renew_check_interval: u64,

    #[serde(default = "default_renew_threshold")]
    pub renew_threshold: u64,

    #[serde(default)]
    pub sane: Option<SaneConfig>,

    #[serde(default)]
    pub wsd: Option<WsdConfig>,

    #[serde(default)]
    pub mfnp: Option<MfnpConfig>,

    #[serde(default)]
    pub profiles: Vec<ScanProfile>,

    #[serde(default)]
    pub discovery: DiscoveryConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanProfile {
    #[serde(skip_deserializing, default)]
    pub id: String,

    pub name: String,

    pub resolution: u32,

    #[serde(default)]
    pub source: Option<String>,

    #[serde(default)]
    pub mode: Option<String>,

    #[serde(default)]
    pub format: Option<String>,

    #[serde(default)]
    pub converter: Option<String>,

    /// Optional per-profile scan backend override (`"wsd"` or `"sane"`).
    /// Inherits top-level `backend` when omitted.
    #[serde(default)]
    pub backend: Option<ScanBackend>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaneConfig {
    pub device: String,

    #[serde(default)]
    pub command: Option<String>,

    #[serde(default)]
    pub args: Vec<String>,

    #[serde(default)]
    pub format: Option<String>,

    #[serde(default = "default_timeout")]
    pub timeout: u64,

    #[serde(default)]
    pub converters: HashMap<String, ConverterConfig>,
}

impl SaneConfig {
    pub fn timeout_duration(&self) -> Duration {
        Duration::from_secs(if self.timeout > 0 {
            self.timeout
        } else {
            DEFAULT_TIMEOUT_SECS
        })
    }

    pub fn to_sane_options(&self) -> SaneOptions {
        SaneOptions {
            device: self.device.clone(),
            command: self.command.clone(),
            args: self.args.clone(),
            format: self.format.clone(),
            timeout: self.timeout_duration(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsdConfig {
    #[serde(default = "default_timeout")]
    pub timeout: u64,

    #[serde(default)]
    pub converters: HashMap<String, ConverterConfig>,
}

impl Default for WsdConfig {
    fn default() -> Self {
        Self {
            timeout: default_timeout(),
            converters: HashMap::new(),
        }
    }
}

impl WsdConfig {
    pub fn timeout_duration(&self) -> Duration {
        Duration::from_secs(if self.timeout > 0 {
            self.timeout
        } else {
            DEFAULT_TIMEOUT_SECS
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MfnpConfig {
    /// Canon scanner IP or hostname. If omitted, auto-discovers via UDP broadcast on `port`.
    #[serde(default)]
    pub host: Option<String>,

    #[serde(default = "default_mfnp_port")]
    pub port: u16,

    #[serde(default = "default_mfnp_poll_interval_ms")]
    pub poll_interval_ms: u64,

    #[serde(default = "default_mfnp_timeout_ms")]
    pub timeout_ms: u64,

    /// Virtual computer names registered on the Canon scanner's LCD menu.
    /// If omitted, a single default client is registered mapping buttons 1..=4 to the first 4 profiles.
    #[serde(default)]
    pub clients: Vec<MfnpClientConfig>,
}

impl Default for MfnpConfig {
    fn default() -> Self {
        Self {
            host: None,
            port: default_mfnp_port(),
            poll_interval_ms: default_mfnp_poll_interval_ms(),
            timeout_ms: default_mfnp_timeout_ms(),
            clients: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MfnpClientConfig {
    /// Display name shown on the Canon scanner's LCD menu (max 63 bytes).
    pub name: String,

    /// Optional MFNP protocol hostname field (defaults to the OS hostname for a single client
    /// so `sane-pixma` `cmd=0x10` scan sessions match the registered push-scan client).
    #[serde(default)]
    pub host_name: Option<String>,

    /// Button mapping: key is "1".."4" or alias ("color", "bw", "custom1", "custom2"),
    /// value is a profile `name` or `id` (e.g. "p1") from `[[profiles]]`.
    #[serde(default)]
    pub buttons: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ConverterConfig {
    #[serde(default)]
    pub command: Option<String>,

    #[serde(default)]
    pub args: Vec<String>,

    #[serde(default)]
    pub ext: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryConfig {
    #[serde(default)]
    pub ipv6: bool,

    #[serde(default)]
    pub multicast_interface: u32,

    #[serde(default = "default_instance_id")]
    pub instance_id: u32,

    #[serde(default = "default_probe_delay")]
    pub probe_delay: u64,

    #[serde(default = "default_probe_interval")]
    pub probe_interval: u64,

    #[serde(default = "default_probe_count")]
    pub probe_count: i32,
}

impl DiscoveryConfig {
    pub fn to_wsd_discovery_config(&self) -> wsd_scan::discovery::DiscoveryConfig {
        wsd_scan::discovery::DiscoveryConfig {
            ipv6: self.ipv6,
            multicast_interface: self.multicast_interface,
            probe_delay: Duration::from_secs(self.probe_delay),
            probe_interval: Duration::from_secs(self.probe_interval),
            probe_count: self.probe_count,
        }
    }
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            ipv6: false,
            multicast_interface: 0,
            instance_id: default_instance_id(),
            probe_delay: default_probe_delay(),
            probe_interval: default_probe_interval(),
            probe_count: default_probe_count(),
        }
    }
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

fn default_endpoint() -> String {
    DEFAULT_ENDPOINT.to_string()
}

fn default_subscription_ttl() -> u64 {
    DEFAULT_SUBSCRIPTION_TTL
}

fn default_removal_grace_ms() -> u64 {
    DEFAULT_REMOVAL_GRACE_MS
}

fn default_renew_check_interval() -> u64 {
    DEFAULT_RENEW_CHECK_INTERVAL
}

fn default_renew_threshold() -> u64 {
    DEFAULT_RENEW_THRESHOLD
}

fn default_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_mfnp_port() -> u16 {
    DEFAULT_MFNP_PORT
}

fn default_mfnp_poll_interval_ms() -> u64 {
    DEFAULT_MFNP_POLL_INTERVAL_MS
}

fn default_mfnp_timeout_ms() -> u64 {
    DEFAULT_MFNP_TIMEOUT_MS
}

fn default_instance_id() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(1)
}

fn default_probe_delay() -> u64 {
    2
}

fn default_probe_interval() -> u64 {
    30
}

fn default_probe_count() -> i32 {
    5
}

impl AppConfig {
    /// Loads configuration with layered precedence:
    /// 1. TOML file (`cli.config`)
    /// 2. `WSD_*` environment variables (`__` separates nested sections, e.g. `WSD_SANE__ENABLED`)
    /// 3. CLI flags (`CliArgs`)
    pub fn load(cli: &CliArgs) -> Result<Self> {
        let env = Env::prefixed("WSD_").split("__").ignore(&["config"]);
        Self::load_with_provider(cli, env)
    }

    /// Same as [`Self::load`], allowing tests to inject a custom `figment::Provider` instead of `std::env`.
    pub fn load_with_provider<P: Provider>(cli: &CliArgs, env_provider: P) -> Result<Self> {
        if cli.config != Path::new(DEFAULT_CONFIG_PATH) && !cli.config.exists() {
            bail!("Configuration file not found: {}", cli.config.display());
        }

        let figment = Figment::new()
            .merge(Toml::file(&cli.config))
            .merge(env_provider)
            .merge(Serialized::defaults(cli));

        let mut cfg: AppConfig = figment
            .extract()
            .with_context(|| format!("Failed to load configuration from {}", cli.config.display()))?;

        if cfg.ip.trim().is_empty() {
            cfg.ip = resolve_host_ip(cfg.discovery.ipv6);
        }

        let trimmed_ep = cfg.endpoint.trim();
        if trimmed_ep.is_empty() {
            cfg.endpoint = DEFAULT_ENDPOINT.to_string();
        } else if !trimmed_ep.starts_with('/') {
            cfg.endpoint = format!("/{trimmed_ep}");
        } else if trimmed_ep.len() != cfg.endpoint.len() {
            cfg.endpoint = trimmed_ep.to_string();
        }

        // Assign compact ClientContext IDs ("p1", "p2", ...) so Subscribe envelopes stay well below
        // embedded MFP XML buffer limits (~2 KB on some scanners).
        for (idx, profile) in cfg.profiles.iter_mut().enumerate() {
            if profile.id.is_empty() {
                profile.id = format!("p{}", idx + 1);
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn bind_ip(&self) -> Result<IpAddr> {
        parse_bind_ip(&self.ip)
    }

    pub fn wsd_enabled(&self) -> bool {
        matches!(self.menu, MenuMode::Wsd | MenuMode::Both)
    }

    pub fn mfnp_enabled(&self) -> bool {
        matches!(self.menu, MenuMode::Mfnp | MenuMode::Both)
    }

    pub fn effective_profile_backend(&self, profile: &ScanProfile) -> ScanBackend {
        profile.backend.unwrap_or(self.backend)
    }

    pub fn profile_backend_by_id(&self, profile_id: &str) -> ScanBackend {
        self.profiles
            .iter()
            .find(|p| p.id == profile_id)
            .map(|p| self.effective_profile_backend(p))
            .unwrap_or(self.backend)
    }

    pub fn uses_sane_backend(&self) -> bool {
        if self.mfnp_enabled() {
            return true;
        }
        if !self.wsd_enabled() {
            return false;
        }
        if self.profiles.is_empty() {
            self.backend == ScanBackend::Sane
        } else {
            self.profiles
                .iter()
                .any(|p| self.effective_profile_backend(p) == ScanBackend::Sane)
        }
    }

    pub fn uses_wsd_backend(&self) -> bool {
        if !self.wsd_enabled() {
            return false;
        }
        if self.profiles.is_empty() {
            self.backend == ScanBackend::Wsd
        } else {
            self.profiles
                .iter()
                .any(|p| self.effective_profile_backend(p) == ScanBackend::Wsd)
        }
    }

    pub fn eventing_config(&self) -> EventingConfig {
        EventingConfig::from_host_port_path(
            &self.ip,
            self.port,
            &self.endpoint,
            Duration::from_secs(self.subscription_ttl),
        )
    }

    pub fn wsd_timeout(&self) -> Duration {
        self.wsd
            .as_ref()
            .map(WsdConfig::timeout_duration)
            .unwrap_or_else(|| Duration::from_secs(DEFAULT_TIMEOUT_SECS))
    }

    pub fn sane_timeout(&self) -> Duration {
        self.sane
            .as_ref()
            .map(SaneConfig::timeout_duration)
            .unwrap_or_else(|| Duration::from_secs(DEFAULT_TIMEOUT_SECS))
    }

    pub fn validate(&self) -> Result<()> {
        if self.wsd_enabled() {
            let _ = self.bind_ip()?;
            if self.renew_check_interval == 0 {
                bail!("renew_check_interval must be greater than 0");
            }
        }

        if self.subscription_ttl == 0 {
            bail!("subscription_ttl must be greater than 0");
        }

        if self.output_dir.trim().is_empty() || !Path::new(&self.output_dir).is_dir() {
            bail!(
                "output_dir must point to an existing directory: '{}'",
                self.output_dir
            );
        }

        if self.uses_sane_backend() {
            let has_sane_device = self
                .sane
                .as_ref()
                .is_some_and(|s| !s.device.trim().is_empty());
            if !has_sane_device {
                bail!("sane.device must be configured when SANE backend or MFNP menu is used");
            }
        }

        if self.mfnp_enabled() {
            let default_mfnp = MfnpConfig::default();
            let mfnp = self.mfnp.as_ref().unwrap_or(&default_mfnp);
            crate::mfnp_mapping::validate_config(mfnp, &self.profiles)?;
            for client in crate::mfnp_mapping::resolve_clients(mfnp, &self.profiles)? {
                for profile in client.buttons.values() {
                    if let Some(conv) = profile.converter.as_deref().filter(|c| !c.is_empty()) {
                        let defined = self
                            .sane
                            .as_ref()
                            .is_some_and(|s| s.converters.contains_key(conv));
                        if !defined {
                            bail!(
                                "profile '{}' references unknown sane converter '{}' (used by mfnp client '{}')",
                                profile.name,
                                conv,
                                client.name
                            );
                        }
                    }
                }
            }
        }

        if self.wsd_enabled() {
            for profile in &self.profiles {
                if let Some(conv) = profile.converter.as_deref().filter(|c| !c.is_empty()) {
                    let backend = self.effective_profile_backend(profile);
                    let defined = match backend {
                        ScanBackend::Wsd => self
                            .wsd
                            .as_ref()
                            .is_some_and(|w| w.converters.contains_key(conv)),
                        ScanBackend::Sane => self
                            .sane
                            .as_ref()
                            .is_some_and(|s| s.converters.contains_key(conv)),
                    };
                    if !defined {
                        let section = match backend {
                            ScanBackend::Wsd => "wsd",
                            ScanBackend::Sane => "sane",
                        };
                        bail!(
                            "profile '{}' references unknown {section} converter '{conv}'",
                            profile.name
                        );
                    }
                }
            }
        }

        if self.uses_sane_backend()
            && let Some(sane) = &self.sane
            && sane.format.as_deref().is_some_and(|f| !f.is_empty())
        {
            let has_default = sane
                .converters
                .get("default")
                .and_then(|c| c.command.as_deref())
                .is_some_and(|p| !p.is_empty());

            if !has_default {
                bail!("sane.converters.default must define 'command' when sane.format is set");
            }
        }

        let all_converters = self
            .sane
            .iter()
            .flat_map(|s| s.converters.values())
            .chain(self.wsd.iter().flat_map(|w| w.converters.values()));

        for converter in all_converters {
            if let Some(ext) = &converter.ext
                && (ext.is_empty() || !ext.chars().all(|c| c.is_ascii_alphanumeric()))
            {
                bail!("converter ext must contain only letters and digits: '{ext}'");
            }
        }

        Ok(())
    }
}

/// Parses a configured IP address (allowing optional IPv6 `[...]` brackets).
pub fn parse_bind_ip(raw: &str) -> Result<IpAddr> {
    let bare = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    bare.parse::<IpAddr>()
        .with_context(|| format!("Invalid listen IP address '{raw}'"))
}

pub fn resolve_host_ip(prefer_ipv6: bool) -> String {
    // Connecting a UDP socket does not transmit packets; the OS picks the outbound LAN IP.
    if prefer_ipv6
        && let Ok(socket) = UdpSocket::bind("[::]:0")
        && socket.connect(IPV6_PROBE_ADDR).is_ok()
        && let Ok(local_addr) = socket.local_addr()
        && let IpAddr::V6(ipv6) = local_addr.ip()
        && !ipv6.is_loopback()
        && !ipv6.is_unspecified()
    {
        return ipv6.to_string();
    }

    if let Ok(socket) = UdpSocket::bind("0.0.0.0:0")
        && socket.connect(IP_PROBE_ADDR).is_ok()
        && let Ok(local_addr) = socket.local_addr()
        && let IpAddr::V4(ipv4) = local_addr.ip()
        && !ipv4.is_loopback()
    {
        return ipv4.to_string();
    }

    if prefer_ipv6 {
        "::1".to_string()
    } else {
        "127.0.0.1".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_args_parses_flags_and_defaults() {
        let cli = CliArgs::try_parse_from([
            "wsd-scan-service",
            "-c",
            "/tmp/custom.toml",
            "--port",
            "8080",
            "--output-dir",
            "/scans",
        ])
        .unwrap();

        assert_eq!(cli.config, PathBuf::from("/tmp/custom.toml"));
        assert_eq!(cli.port, Some(8080));
        assert_eq!(cli.output_dir.as_deref(), Some("/scans"));
        assert_eq!(cli.ip, None);
    }

    #[test]
    fn unknown_field_in_toml_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.toml");
        std::fs::write(
            &path,
            format!("output_dir = {:?}\ntypo_field = 123\n", dir.path()),
        )
        .unwrap();

        let cli = CliArgs {
            config: path,
            ..Default::default()
        };
        let err = AppConfig::load_with_provider(&cli, Figment::new()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("typo_field"), "unexpected error: {msg}");
    }

    #[test]
    fn explicit_missing_config_file_returns_error() {
        let cli = CliArgs {
            config: PathBuf::from("/nonexistent/path/config.toml"),
            ..Default::default()
        };
        let err = AppConfig::load_with_provider(&cli, Figment::new()).unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[test]
    fn layered_precedence_cli_overrides_env_overrides_toml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            format!(
                "ip = \"10.0.0.1\"\nport = 5000\noutput_dir = {:?}\n\n[discovery]\nprobe_count = 5\n",
                dir.path()
            ),
        )
        .unwrap();

        // Simulate env layer overriding port and nested discovery.probe_count
        let env_layer = Toml::string("port = 6000\n[discovery]\nprobe_count = 12\n");
        let cli = CliArgs {
            config: path,
            port: Some(7000), // CLI must win over env and TOML
            ..Default::default()
        };

        let cfg = AppConfig::load_with_provider(&cli, env_layer).unwrap();
        assert_eq!(cfg.ip, "10.0.0.1"); // from TOML
        assert_eq!(cfg.discovery.probe_count, 12); // from env layer
        assert_eq!(cfg.port, 7000); // from CLI
    }

    #[test]
    fn zero_subscription_ttl_and_renew_interval_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            format!("output_dir = {:?}\nsubscription_ttl = 0\n", dir.path()),
        )
        .unwrap();

        let cli = CliArgs {
            config: path,
            ..Default::default()
        };
        let err = AppConfig::load_with_provider(&cli, Figment::new()).unwrap_err();
        assert!(err.to_string().contains("subscription_ttl"));

        let renew_path = dir.path().join("zero-renew.toml");
        std::fs::write(
            &renew_path,
            format!("output_dir = {:?}\nrenew_check_interval = 0\n", dir.path()),
        )
        .unwrap();
        let err = AppConfig::load_with_provider(
            &CliArgs {
                config: renew_path,
                ..Default::default()
            },
            Figment::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("renew_check_interval"));
    }

    #[test]
    fn invalid_ip_is_rejected_and_endpoint_is_normalized() {
        let dir = tempfile::tempdir().unwrap();
        let bad_ip_path = dir.path().join("bad-ip.toml");
        std::fs::write(
            &bad_ip_path,
            format!("ip = \"not-an-ip\"\noutput_dir = {:?}\n", dir.path()),
        )
        .unwrap();
        let err = AppConfig::load_with_provider(
            &CliArgs {
                config: bad_ip_path,
                ..Default::default()
            },
            Figment::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("Invalid listen IP"));

        let ep_path = dir.path().join("ep.toml");
        std::fs::write(
            &ep_path,
            format!(
                "ip = \"[127.0.0.1]\"\nendpoint = \"wsd/custom\"\noutput_dir = {:?}\n",
                dir.path()
            ),
        )
        .unwrap();
        let cfg = AppConfig::load_with_provider(
            &CliArgs {
                config: ep_path,
                ..Default::default()
            },
            Figment::new(),
        )
        .unwrap();
        assert_eq!(cfg.endpoint, "/wsd/custom");
        assert_eq!(cfg.bind_ip().unwrap(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }
}
