use std::collections::HashMap;
use std::time::Duration;

use tempfile::tempdir;

use wsd_scan_service::config::ConverterConfig;
use wsd_scan_service::scanner::converter::ImageConverterService;
use wsd_scan_service::scanner::process::{ProcessError, run_process};

#[tokio::test]
async fn image_converter_passthrough_rename_process_and_cleanup() {
    let dir = tempdir().unwrap();
    let service = ImageConverterService::new(dir.path().to_string_lossy());

    // 1. Passthrough
    let in1 = dir.path().join("in1");
    std::fs::write(&in1, "raw").unwrap();
    let out1 = service
        .transform(in1.clone(), None, None, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(out1, in1);

    // 2. Extension-only rename
    let in2 = dir.path().join("in2");
    std::fs::write(&in2, "pnm-data").unwrap();
    let mut convs = HashMap::new();
    convs.insert(
        "default".to_string(),
        ConverterConfig {
            command: None,
            args: vec![],
            ext: Some("pnm".to_string()),
        },
    );
    let out2 = service
        .transform(in2.clone(), None, Some(&convs), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(out2, dir.path().join("in2.pnm"));
    assert!(!in2.exists());
    assert_eq!(std::fs::read_to_string(&out2).unwrap(), "pnm-data");

    // 3. External process copy + input cleanup
    let in3 = dir.path().join("in3");
    std::fs::write(&in3, "copied").unwrap();
    convs.insert(
        "copy".to_string(),
        ConverterConfig {
            command: Some("/bin/cp".to_string()),
            args: vec!["{InputPath}".to_string(), "{OutputPath}".to_string()],
            ext: Some("png".to_string()),
        },
    );
    let out3 = service
        .transform(in3.clone(), Some("copy"), Some(&convs), Duration::from_secs(5))
        .await
        .unwrap();
    assert!(!in3.exists());
    assert!(out3.to_string_lossy().ends_with(".png"));
    assert_eq!(std::fs::read_to_string(&out3).unwrap(), "copied");
    let _ = std::fs::remove_file(&out3);

    // 4. Failure deletes input and partial output
    let in4 = dir.path().join("in4");
    std::fs::write(&in4, "fail").unwrap();
    convs.insert(
        "broken".to_string(),
        ConverterConfig {
            command: Some("/bin/sh".to_string()),
            args: vec![
                "-c".to_string(),
                "echo partial > \"$1\"; exit 1".to_string(),
                "_".to_string(),
                "{OutputPath}".to_string(),
            ],
            ext: Some("jpg".to_string()),
        },
    );
    assert!(
        service
            .transform(in4.clone(), Some("broken"), Some(&convs), Duration::from_secs(5))
            .await
            .is_err()
    );
    assert!(!in4.exists());
}

#[tokio::test]
async fn process_runner_success_exit_code_and_timeout() {
    let tmp = std::env::temp_dir();

    run_process(
        "/bin/sh",
        &["-c".to_string(), "echo ok".to_string()],
        &tmp,
        "TestOk",
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let err = run_process(
        "/bin/sh",
        &["-c".to_string(), "exit 42".to_string()],
        &tmp,
        "TestFail",
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ProcessError::NonZeroExit { code: 42, .. }));

    let err = run_process(
        "/bin/sh",
        &["-c".to_string(), "sleep 10".to_string()],
        &tmp,
        "TestTimeout",
        Duration::from_millis(150),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ProcessError::Timeout { .. }));

    // Timeout must kill grandchild processes in the process group and never hang on open pipes
    let start = std::time::Instant::now();
    let err = run_process(
        "/bin/sh",
        &["-c".to_string(), "sleep 30 & wait".to_string()],
        &tmp,
        "TestGrandchildTimeout",
        Duration::from_millis(150),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ProcessError::Timeout { .. }));
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "run_process hung waiting for grandchild pipes: {:?}",
        start.elapsed()
    );

    // Timeout must escalate from SIGTERM to SIGKILL when a process ignores SIGTERM
    let start = std::time::Instant::now();
    let err = run_process(
        "/bin/sh",
        &[
            "-c".to_string(),
            "trap '' TERM; sleep 30 & wait".to_string(),
        ],
        &tmp,
        "TestSigtermIgnoredTimeout",
        Duration::from_millis(150),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ProcessError::Timeout { .. }));
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "run_process failed to escalate SIGTERM -> SIGKILL: {:?}",
        start.elapsed()
    );
}
