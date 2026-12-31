use std::time::Duration;

use sane_scan::{ProcessError, ProcessRunner, run_process};

#[tokio::test]
async fn process_runner_success_exit_code_and_timeout() {
    let tmp = std::env::temp_dir();

    ProcessRunner::run(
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
