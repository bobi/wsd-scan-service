use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use canon_mfnp::{
    ButtonEventHandler, MfnpButtonEvent, MfnpClientRegistration, MfnpOptions, button_label, run_mfnp,
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use wsd_scan::{InputSource, ScanTicket};

use crate::backend::{DirectScanJobStarter, ScanExecutor};
use crate::config::{MFNP_MAX_NAME_LEN, MfnpConfig, ScanBackend, ScanProfile};

#[derive(Debug, Clone)]
pub struct ResolvedMfnpClient {
    /// Display label sent in `sub=0x0001` extra[195] (shown on Canon LCD).
    pub name: String,
    /// Protocol hostname sent in `host[64]` (matched by Canon against `sane-pixma` `cmd=0x10`).
    pub host_name: String,
    pub buttons: HashMap<u8, ScanProfile>,
}

/// Bridges Canon MFNP button press events to configured `[[profiles]]` and [`DirectScanJobStarter`].
pub struct ProfileButtonHandler {
    buttons_by_client: HashMap<String, HashMap<u8, ScanProfile>>,
    job_starter: Arc<dyn DirectScanJobStarter>,
    sane_backend: Arc<dyn ScanExecutor>,
}

impl ProfileButtonHandler {
    pub fn new(
        clients: &[ResolvedMfnpClient],
        job_starter: Arc<dyn DirectScanJobStarter>,
        sane_backend: Arc<dyn ScanExecutor>,
    ) -> Self {
        let buttons_by_client = clients
            .iter()
            .map(|c| (c.name.clone(), c.buttons.clone()))
            .collect();
        Self {
            buttons_by_client,
            job_starter,
            sane_backend,
        }
    }
}

impl ButtonEventHandler for ProfileButtonHandler {
    fn handles_button(&self, client_name: &str, button_code: u8) -> bool {
        self.buttons_by_client
            .get(client_name)
            .is_some_and(|buttons| buttons.contains_key(&button_code))
    }

    fn on_button_pressed(&self, event: MfnpButtonEvent) -> Option<oneshot::Receiver<()>> {
        let Some(profile) = self
            .buttons_by_client
            .get(&event.client_name)
            .and_then(|buttons| buttons.get(&event.button_code))
        else {
            warn!(
                client = %event.client_name,
                button = event.button_code,
                label = button_label(event.button_code),
                "Canon MFNP button pressed, but no profile is mapped to this button"
            );
            return None;
        };

        info!(
            client = %event.client_name,
            button = event.button_code,
            label = button_label(event.button_code),
            profile = %profile.name,
            "Canon MFNP button pressed; starting scan job"
        );

        let scanner_ip = event.scanner_addr.ip().to_string();
        let ticket = build_scan_ticket(profile);
        let device_id = format!("mfnp:{scanner_ip}:{}", event.client_name);
        Some(self.job_starter.start_direct_job(
            device_id,
            scanner_ip,
            ticket,
            Arc::clone(&self.sane_backend),
        ))
    }
}

/// Resolves config-level MFNP clients and profiles, then runs the [`canon_mfnp`] push-scan loop.
pub async fn run_mfnp_service(
    config: MfnpConfig,
    profiles: Vec<ScanProfile>,
    job_starter: Arc<dyn DirectScanJobStarter>,
    sane_backend: Arc<dyn ScanExecutor>,
    cancel: CancellationToken,
) -> Result<()> {
    let resolved = resolve_clients(&config, &profiles)?;
    let handler = Arc::new(ProfileButtonHandler::new(
        &resolved,
        job_starter,
        sane_backend,
    ));
    let options = build_mfnp_options(&config, &resolved);
    run_mfnp(options, handler, cancel).await
}

pub fn build_mfnp_options(config: &MfnpConfig, clients: &[ResolvedMfnpClient]) -> MfnpOptions {
    MfnpOptions {
        host: config.host.clone(),
        port: config.port,
        poll_interval: Duration::from_millis(config.poll_interval_ms),
        timeout: Duration::from_millis(config.timeout_ms),
        clients: clients
            .iter()
            .map(|c| MfnpClientRegistration {
                name: c.name.clone(),
                host_name: c.host_name.clone(),
            })
            .collect(),
    }
}

pub fn parse_button_key(key: &str) -> Result<u8> {
    let normalized = key.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "color" | "color_scan" | "color-scan" => Ok(1),
        "bw" | "b&w" | "gray" | "grayscale" | "bw_scan" | "bw-scan" => Ok(2),
        "custom1" | "custom_1" | "custom-1" => Ok(3),
        "custom2" | "custom_2" | "custom-2" => Ok(4),
        other => {
            let parsed: u8 = other.parse().with_context(|| {
                format!(
                    "Invalid mfnp button key '{key}': expected 1..=255 or alias (color, bw, custom1, custom2)"
                )
            })?;
            if parsed == 0 {
                bail!("Invalid mfnp button key '{key}': button code must be >= 1");
            }
            Ok(parsed)
        }
    }
}

pub fn validate_config(mfnp: &MfnpConfig, profiles: &[ScanProfile]) -> Result<()> {
    if mfnp.port == 0 {
        bail!("mfnp.port must be greater than 0");
    }
    if mfnp.poll_interval_ms == 0 {
        bail!("mfnp.poll_interval_ms must be greater than 0");
    }
    if mfnp.timeout_ms == 0 {
        bail!("mfnp.timeout_ms must be greater than 0");
    }
    if let Some(host) = &mfnp.host
        && host.trim().is_empty()
    {
        bail!("mfnp.host must not be empty when specified");
    }
    let clients = resolve_clients(mfnp, profiles)?;
    for client in &clients {
        for (button_code, profile) in &client.buttons {
            if profile.backend == Some(ScanBackend::Wsd) {
                bail!(
                    "mfnp client '{}' button {} references profile '{}' with backend = 'wsd', which is not supported by Canon MFNP",
                    client.name,
                    button_code,
                    profile.name
                );
            }
        }
    }
    Ok(())
}

pub fn resolve_clients(
    mfnp: &MfnpConfig,
    profiles: &[ScanProfile],
) -> Result<Vec<ResolvedMfnpClient>> {
    if mfnp.clients.is_empty() {
        if profiles.is_empty() {
            bail!("At least one [[profiles]] entry must be configured when MFNP menu is enabled");
        }
        let default_name = system_hostname().to_string();
        return Ok(vec![ResolvedMfnpClient {
            name: default_name.clone(),
            host_name: default_name,
            buttons: default_button_mapping(profiles),
        }]);
    }

    let mut seen_names = HashSet::new();
    let mut resolved = Vec::with_capacity(mfnp.clients.len());
    let single_client = mfnp.clients.len() == 1;

    for client in &mfnp.clients {
        let name = client.name.trim();
        if name.is_empty() {
            bail!("mfnp.clients[].name must not be empty");
        }
        if name.len() > MFNP_MAX_NAME_LEN {
            bail!(
                "mfnp.clients[].name '{}' exceeds {} bytes",
                name,
                MFNP_MAX_NAME_LEN
            );
        }
        if !seen_names.insert(name.to_string()) {
            bail!("Duplicate mfnp.clients[].name '{}'", name);
        }

        let host_name = match &client.host_name {
            Some(explicit) => {
                let trimmed = explicit.trim();
                if trimmed.is_empty() || trimmed.len() > MFNP_MAX_NAME_LEN {
                    bail!(
                        "mfnp.clients[].host_name '{}' must be 1..={} bytes",
                        trimmed,
                        MFNP_MAX_NAME_LEN
                    );
                }
                trimmed.to_string()
            }
            None if single_client => system_hostname().to_string(),
            None => name.to_string(),
        };

        let buttons = if client.buttons.is_empty() {
            if profiles.is_empty() {
                bail!(
                    "mfnp client '{}' has no button mappings and [[profiles]] is empty",
                    name
                );
            }
            default_button_mapping(profiles)
        } else {
            let mut map = HashMap::with_capacity(client.buttons.len());
            for (raw_key, profile_ref) in &client.buttons {
                let code = parse_button_key(raw_key)?;
                let profile = find_profile(profiles, profile_ref).ok_or_else(|| {
                    anyhow::anyhow!(
                        "mfnp client '{}' button '{}' references unknown profile '{}'",
                        name,
                        raw_key,
                        profile_ref
                    )
                })?;
                if map.insert(code, profile.clone()).is_some() {
                    bail!(
                        "mfnp client '{}' maps button {} more than once",
                        name,
                        code
                    );
                }
            }
            map
        };

        resolved.push(ResolvedMfnpClient {
            name: name.to_string(),
            host_name,
            buttons,
        });
    }

    Ok(resolved)
}

pub fn build_scan_ticket(profile: &ScanProfile) -> ScanTicket {
    let input_source = profile.source.as_deref().map(InputSource::parse);
    let images_to_transfer = if input_source.as_ref().is_some_and(InputSource::is_adf) {
        0
    } else {
        1
    };
    ScanTicket {
        format: profile.format.clone().unwrap_or_else(|| "jfif".to_string()),
        quality: 100,
        input_source,
        content_type: profile.mode.clone().unwrap_or_else(|| "Photo".to_string()),
        size_auto_detect: true,
        images_to_transfer,
        resolution: profile.resolution,
        image_converter: profile.converter.clone(),
    }
}

fn default_button_mapping(profiles: &[ScanProfile]) -> HashMap<u8, ScanProfile> {
    profiles
        .iter()
        .take(4)
        .enumerate()
        .map(|(idx, p)| ((idx + 1) as u8, p.clone()))
        .collect()
}

fn find_profile<'a>(profiles: &'a [ScanProfile], query: &str) -> Option<&'a ScanProfile> {
    let q = query.trim();
    profiles
        .iter()
        .find(|p| p.name == q || p.id == q)
        .or_else(|| {
            profiles
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case(q) || p.id.eq_ignore_ascii_case(q))
        })
}

fn system_hostname() -> &'static str {
    static HOSTNAME: OnceLock<String> = OnceLock::new();
    HOSTNAME.get_or_init(|| {
        let raw = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                std::process::Command::new("hostname")
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| String::from_utf8(o.stdout).ok())
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_default();

        let sanitized: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(MFNP_MAX_NAME_LEN)
            .collect();

        if sanitized.is_empty() {
            "WsdScanService".to_string()
        } else {
            sanitized
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MfnpClientConfig;

    #[test]
    fn resolves_client_button_aliases_and_rejects_invalid_mappings() {
        let profiles = vec![
            ScanProfile {
                id: "p1".to_string(),
                name: "Color 300".to_string(),
                resolution: 300,
                source: None,
                mode: Some("Color".to_string()),
                format: None,
                converter: None,
                backend: None,
            },
            ScanProfile {
                id: "p2".to_string(),
                name: "Gray 300".to_string(),
                resolution: 300,
                source: None,
                mode: Some("Gray".to_string()),
                format: None,
                converter: Some("autocrop".to_string()),
                backend: None,
            },
        ];

        let mut buttons = HashMap::new();
        buttons.insert("color".to_string(), "Color 300".to_string());
        buttons.insert("bw".to_string(), "p2".to_string());
        buttons.insert("3".to_string(), "Color 300".to_string());

        let mfnp = MfnpConfig {
            host: Some("192.168.8.20".to_string()),
            clients: vec![MfnpClientConfig {
                name: "Scan Server".to_string(),
                host_name: None,
                buttons,
            }],
            ..MfnpConfig::default()
        };

        let resolved = resolve_clients(&mfnp, &profiles).unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].buttons[&1].name, "Color 300");
        assert_eq!(resolved[0].buttons[&2].name, "Gray 300");
        assert_eq!(resolved[0].buttons[&3].name, "Color 300");

        // Duplicate alias ("1" and "color") must fail
        let mut dup = HashMap::new();
        dup.insert("1".to_string(), "Color 300".to_string());
        dup.insert("color".to_string(), "Gray 300".to_string());
        let bad_mfnp = MfnpConfig {
            clients: vec![MfnpClientConfig {
                name: "Scan Server".to_string(),
                host_name: None,
                buttons: dup,
            }],
            ..MfnpConfig::default()
        };
        assert!(resolve_clients(&bad_mfnp, &profiles).is_err());
    }
}
