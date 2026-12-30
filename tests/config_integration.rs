use std::path::PathBuf;

use figment::Figment;
use figment::providers::{Format, Toml};
use tempfile::tempdir;
use wsd_scan_service::config::{AppConfig, CliArgs};

#[test]
fn loads_real_docker_config_toml_with_cli_and_nested_overrides() {
    let dir = tempdir().unwrap();
    let cli = CliArgs {
        config: PathBuf::from("docker/config.toml"),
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
    assert!(wsd.converters.contains_key("autocrop"));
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
