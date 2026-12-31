use std::path::Path;

use figment::Figment;
use figment::providers::{Format, Toml};
use tempfile::tempdir;
use wsd_scan_service::config::{AppConfig, CliArgs};

#[test]
fn loads_real_docker_config_toml_with_cli_and_nested_overrides() {
    let dir = tempdir().unwrap();
    let cli = CliArgs {
        config: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docker/config.toml"),
        ip: Some("127.0.0.1".to_string()),
        output_dir: Some(dir.path().to_string_lossy().into_owned()),
        ..Default::default()
    };

    // Simulate nested WSD_SANE__ENABLED=false override via figment layer
    let env_layer = Toml::string("[sane]\nenabled = false\n");
    let cfg = AppConfig::load_with_provider(&cli, env_layer).unwrap();

    assert_eq!(cfg.ip, "127.0.0.1");
    assert_eq!(cfg.port, 5000);
    assert_eq!(cfg.endpoint, "/wsd/scan");
    assert_eq!(cfg.profiles.len(), 4);
    assert!(cfg.profiles.iter().all(|p| !p.id.is_empty()));

    let sane = cfg.sane.as_ref().unwrap();
    assert!(!sane.enabled); // overridden by env layer while keeping rest of [sane]
    assert_eq!(sane.device, "pixma:MF220_{Ip}");
    assert_eq!(sane.format.as_deref(), Some("pnm"));
    assert!(sane.converters.contains_key("default"));
    assert!(sane.converters.contains_key("autocrop"));

    let wsd = cfg.wsd.as_ref().unwrap();
    assert!(wsd.enabled);
    assert!(wsd.converters.contains_key("autocrop"));
    assert!(cfg.wsd_enabled());
    assert!(!cfg.mfnp_enabled());
}

#[test]
fn protocol_toggles_and_mfnp_validation() {
    let dir = tempdir().unwrap();

    // Both WSD and MFNP disabled -> rejected
    let both_off = dir.path().join("both-off.toml");
    std::fs::write(
        &both_off,
        format!(
            "ip = \"127.0.0.1\"\noutput_dir = {:?}\n\n[wsd]\nenabled = false\n\n[mfnp]\nenabled = false\n",
            dir.path()
        ),
    )
    .unwrap();
    let err = AppConfig::load_with_provider(
        &CliArgs {
            config: both_off,
            ..Default::default()
        },
        Figment::new(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("At least one scan protocol"));

    // MFNP enabled without [sane].device -> rejected
    let no_sane = dir.path().join("mfnp-no-sane.toml");
    std::fs::write(
        &no_sane,
        format!(
            "ip = \"127.0.0.1\"\noutput_dir = {:?}\n\n[wsd]\nenabled = false\n\n[mfnp]\nenabled = true\n\n[[profiles]]\nname = \"Scan 300\"\nresolution = 300\n",
            dir.path()
        ),
    )
    .unwrap();
    let err = AppConfig::load_with_provider(
        &CliArgs {
            config: no_sane,
            ..Default::default()
        },
        Figment::new(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("sane.device"));

    // MFNP-only with WSD disabled + custom client button mapping -> succeeds
    let mfnp_only = dir.path().join("mfnp-only.toml");
    std::fs::write(
        &mfnp_only,
        format!(
            r#"
ip = "127.0.0.1"
output_dir = {:?}

[wsd]
enabled = false

[sane]
enabled = false
device = "pixma:MF220_{{Ip}}"

[mfnp]
enabled = true
host = "192.168.8.20"

[[mfnp.clients]]
name = "Scan Local"
[mfnp.clients.buttons]
color = "Color 300"
bw = "Gray 300"

[[profiles]]
name = "Color 300"
resolution = 300
mode = "Color"

[[profiles]]
name = "Gray 300"
resolution = 300
mode = "Gray"
"#,
            dir.path()
        ),
    )
    .unwrap();
    let cfg = AppConfig::load_with_provider(
        &CliArgs {
            config: mfnp_only,
            ..Default::default()
        },
        Figment::new(),
    )
    .unwrap();
    assert!(!cfg.wsd_enabled());
    assert!(cfg.mfnp_enabled());
    let mfnp = cfg.mfnp.as_ref().unwrap();
    assert_eq!(mfnp.host.as_deref(), Some("192.168.8.20"));
    assert_eq!(mfnp.port, 8610);
    assert_eq!(mfnp.clients.len(), 1);
    assert_eq!(mfnp.clients[0].name, "Scan Local");
}

#[test]
fn missing_output_dir_fails_validation() {
    let missing = std::env::temp_dir().join(format!("missing-dir-{}", uuid::Uuid::new_v4()));
    let cli = CliArgs {
        ip: Some("127.0.0.1".to_string()),
        output_dir: Some(missing.to_string_lossy().into_owned()),
        ..Default::default()
    };

    let err = AppConfig::load_with_provider(&cli, Figment::new()).unwrap_err();
    assert!(err.to_string().contains("output_dir"));
}

#[test]
fn forced_sane_format_without_default_converter_fails_validation() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "ip = \"127.0.0.1\"\noutput_dir = {:?}\n\n[sane]\nenabled = true\ndevice = \"pixma:test\"\nformat = \"pnm\"\n",
            dir.path()
        ),
    )
    .unwrap();

    let cli = CliArgs {
        config: cfg_path,
        ..Default::default()
    };
    let err = AppConfig::load_with_provider(&cli, Figment::new()).unwrap_err();
    assert!(err.to_string().contains("sane.converters.default"));
}

#[test]
fn invalid_converter_extension_fails_validation() {
    let dir = tempdir().unwrap();
    for bad_ext in [".jpg", "../png", "jp g", ""] {
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "ip = \"127.0.0.1\"\noutput_dir = {:?}\n\n[wsd.converters.default]\next = {:?}\n",
                dir.path(),
                bad_ext
            ),
        )
        .unwrap();

        let cli = CliArgs {
            config: cfg_path,
            ..Default::default()
        };
        let err = AppConfig::load_with_provider(&cli, Figment::new()).unwrap_err();
        assert!(
            err.to_string().contains("ext"),
            "expected ext error for '{bad_ext}', got: {err}"
        );
    }
}
