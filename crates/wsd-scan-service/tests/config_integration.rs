use std::path::Path;

use figment::Figment;
use figment::providers::{Format, Toml};
use tempfile::tempdir;
use wsd_scan_service::config::{AppConfig, CliArgs, MenuMode, ScanBackend};

#[test]
fn loads_real_docker_config_toml_with_cli_and_nested_overrides() {
    let dir = tempdir().unwrap();
    let cli = CliArgs {
        config: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docker/config.toml"),
        ip: Some("127.0.0.1".to_string()),
        output_dir: Some(dir.path().to_string_lossy().into_owned()),
        ..Default::default()
    };

    // Simulate WSD_BACKEND=wsd env override while keeping rest of config.toml intact
    let env_layer = Toml::string("backend = \"wsd\"\n");
    let cfg = AppConfig::load_with_provider(&cli, env_layer).unwrap();

    assert_eq!(cfg.ip, "127.0.0.1");
    assert_eq!(cfg.port, 5000);
    assert_eq!(cfg.endpoint, "/wsd/scan");
    assert_eq!(cfg.menu, MenuMode::Wsd);
    assert_eq!(cfg.backend, ScanBackend::Wsd);
    assert!(cfg.wsd_enabled());
    assert!(!cfg.mfnp_enabled());
    assert!(cfg.uses_wsd_backend());
    assert!(!cfg.uses_sane_backend());
    assert_eq!(cfg.profiles.len(), 4);
    assert!(cfg.profiles.iter().all(|p| !p.id.is_empty()));

    let sane = cfg.sane.as_ref().unwrap();
    assert_eq!(sane.device, "pixma:MF220_{Ip}");
    assert_eq!(sane.format.as_deref(), Some("pnm"));
    assert!(sane.converters.contains_key("default"));
    assert!(sane.converters.contains_key("autocrop"));

    let wsd = cfg.wsd.as_ref().unwrap();
    assert!(wsd.converters.contains_key("autocrop"));
}

#[test]
fn menu_modes_per_profile_backend_and_mfnp_validation() {
    let dir = tempdir().unwrap();

    // Global backend = "sane" without [sane].device -> rejected
    let sane_no_device = dir.path().join("sane-no-device.toml");
    std::fs::write(
        &sane_no_device,
        format!(
            "ip = \"127.0.0.1\"\noutput_dir = {:?}\nbackend = \"sane\"\n\n[[profiles]]\nname = \"Scan 300\"\nresolution = 300\n",
            dir.path()
        ),
    )
    .unwrap();
    let err = AppConfig::load_with_provider(
        &CliArgs {
            config: sane_no_device,
            ..Default::default()
        },
        Figment::new(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("sane.device"));

    // Per-profile backend = "sane" (with global backend = "wsd") without [sane].device -> rejected
    let profile_sane_no_device = dir.path().join("profile-sane-no-device.toml");
    std::fs::write(
        &profile_sane_no_device,
        format!(
            "ip = \"127.0.0.1\"\noutput_dir = {:?}\nbackend = \"wsd\"\n\n[[profiles]]\nname = \"Scan 300\"\nresolution = 300\nbackend = \"sane\"\n",
            dir.path()
        ),
    )
    .unwrap();
    let err = AppConfig::load_with_provider(
        &CliArgs {
            config: profile_sane_no_device,
            ..Default::default()
        },
        Figment::new(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("sane.device"));

    // Mixed per-profile backends: global backend = "sane", ADF profile overrides backend = "wsd"
    let mixed_path = dir.path().join("mixed.toml");
    std::fs::write(
        &mixed_path,
        format!(
            r#"
ip = "127.0.0.1"
output_dir = {:?}
menu = "wsd"
backend = "sane"

[sane]
device = "pixma:MF220_{{Ip}}"

[[profiles]]
name = "Flatbed 600"
resolution = 600

[[profiles]]
name = "ADF 300"
resolution = 300
source = "ADF"
backend = "wsd"
"#,
            dir.path()
        ),
    )
    .unwrap();
    let mixed = AppConfig::load_with_provider(
        &CliArgs {
            config: mixed_path,
            ..Default::default()
        },
        Figment::new(),
    )
    .unwrap();
    assert!(mixed.uses_sane_backend());
    assert!(mixed.uses_wsd_backend());
    assert_eq!(mixed.profile_backend_by_id("p1"), ScanBackend::Sane);
    assert_eq!(mixed.profile_backend_by_id("p2"), ScanBackend::Wsd);

    // MFNP menu without [sane].device -> rejected
    let no_sane = dir.path().join("mfnp-no-sane.toml");
    std::fs::write(
        &no_sane,
        format!(
            "ip = \"127.0.0.1\"\noutput_dir = {:?}\nmenu = \"mfnp\"\n\n[[profiles]]\nname = \"Scan 300\"\nresolution = 300\n",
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

    // MFNP button mapped to profile with explicit backend = "wsd" -> rejected
    let mfnp_wsd_btn = dir.path().join("mfnp-wsd-btn.toml");
    std::fs::write(
        &mfnp_wsd_btn,
        format!(
            r#"
ip = "127.0.0.1"
output_dir = {:?}
menu = "both"
backend = "sane"

[sane]
device = "pixma:MF220_{{Ip}}"

[[mfnp.clients]]
name = "Scan Local"
[mfnp.clients.buttons]
color = "ADF WSD"

[[profiles]]
name = "ADF WSD"
resolution = 300
source = "ADF"
backend = "wsd"
"#,
            dir.path()
        ),
    )
    .unwrap();
    let err = AppConfig::load_with_provider(
        &CliArgs {
            config: mfnp_wsd_btn,
            ..Default::default()
        },
        Figment::new(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("backend = 'wsd'"));

    // MFNP-only menu with custom client button mapping -> succeeds
    let mfnp_only = dir.path().join("mfnp-only.toml");
    std::fs::write(
        &mfnp_only,
        format!(
            r#"
ip = "127.0.0.1"
output_dir = {:?}
menu = "mfnp"

[sane]
device = "pixma:MF220_{{Ip}}"

[mfnp]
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
            "ip = \"127.0.0.1\"\noutput_dir = {:?}\nbackend = \"sane\"\n\n[sane]\ndevice = \"pixma:test\"\nformat = \"pnm\"\n",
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

#[test]
fn unknown_profile_converter_and_zero_timeouts_are_handled() {
    let dir = tempdir().unwrap();

    // Unknown converter on a WSD profile -> rejected at startup
    let bad_wsd_conv = dir.path().join("bad-wsd-conv.toml");
    std::fs::write(
        &bad_wsd_conv,
        format!(
            r#"
ip = "127.0.0.1"
output_dir = {:?}
menu = "wsd"
backend = "wsd"

[[profiles]]
name = "Bad Conv"
resolution = 300
converter = "autocrp"
"#,
            dir.path()
        ),
    )
    .unwrap();
    let err = AppConfig::load_with_provider(
        &CliArgs {
            config: bad_wsd_conv,
            ..Default::default()
        },
        Figment::new(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("unknown wsd converter 'autocrp'"));

    // Unknown converter on an MFNP-mapped profile -> rejected at startup
    let bad_mfnp_conv = dir.path().join("bad-mfnp-conv.toml");
    std::fs::write(
        &bad_mfnp_conv,
        format!(
            r#"
ip = "127.0.0.1"
output_dir = {:?}
menu = "mfnp"

[sane]
device = "pixma:MF220_{{Ip}}"

[[profiles]]
name = "Color 300"
resolution = 300
converter = "missing"
"#,
            dir.path()
        ),
    )
    .unwrap();
    let err = AppConfig::load_with_provider(
        &CliArgs {
            config: bad_mfnp_conv,
            ..Default::default()
        },
        Figment::new(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("unknown sane converter 'missing'"));

    // Explicit timeout = 0 falls back to DEFAULT_TIMEOUT_SECS (180s)
    let zero_timeout = dir.path().join("zero-timeout.toml");
    std::fs::write(
        &zero_timeout,
        format!(
            r#"
ip = "127.0.0.1"
output_dir = {:?}
backend = "sane"

[sane]
device = "pixma:MF220_{{Ip}}"
timeout = 0

[wsd]
timeout = 0
"#,
            dir.path()
        ),
    )
    .unwrap();
    let cfg = AppConfig::load_with_provider(
        &CliArgs {
            config: zero_timeout,
            ..Default::default()
        },
        Figment::new(),
    )
    .unwrap();
    assert_eq!(cfg.wsd_timeout(), std::time::Duration::from_secs(180));
    assert_eq!(cfg.sane_timeout(), std::time::Duration::from_secs(180));
    assert_eq!(
        wsd_scan_service::config::WsdConfig::default().timeout_duration(),
        std::time::Duration::from_secs(180)
    );
}
