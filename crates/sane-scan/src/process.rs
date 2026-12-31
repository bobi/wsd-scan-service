use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

#[cfg(windows)]
use process_wrap::tokio::JobObject;
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

const MAX_CAPTURED_STDERR_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const GRACEFUL_TERM_TIMEOUT: Duration = Duration::from_secs(1);
const KILL_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("{name} failed to start: {source}")]
    Spawn {
        name: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{name} timed out after {timeout:?}")]
    Timeout { name: String, timeout: Duration },
    #[error("{name} exit code: {code}")]
    NonZeroExit { name: String, code: i32 },
    #[error("{name} terminated by signal")]
    Terminated { name: String },
}

/// Stateless runner wrapper around [`run_process`] for executing external commands with
/// process-group / job-object timeout cleanup.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessRunner;

impl ProcessRunner {
    pub async fn run(
        program: &str,
        args: &[String],
        working_dir: &Path,
        name: &str,
        timeout: Duration,
    ) -> Result<(), ProcessError> {
        run_process(program, args, working_dir, name, timeout).await
    }
}

/// Performs single-pass `{Key}` template substitution without re-expanding substituted values.
pub fn replace_named_parameters(template: &str, parameters: &HashMap<&str, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;

    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('}') {
            let key = &after_open[..close];
            if !key.contains('{')
                && let Some(value) = parameters.get(key)
            {
                out.push_str(value);
                rest = &after_open[close + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after_open;
    }

    out.push_str(rest);
    out
}

/// Runs an external process inside a process group (Unix) or Job Object (Windows) via
/// `process-wrap`, logging stdout and stderr (`debug!` on success, `error!` on failure/timeout),
/// and terminating the entire process tree on timeout without hanging on stuck pipes.
pub async fn run_process(
    program: &str,
    args: &[String],
    working_dir: &Path,
    name: &str,
    timeout: Duration,
) -> Result<(), ProcessError> {
    run_process_with_expected_exits(program, args, working_dir, name, timeout, &[]).await
}

/// Same as [`run_process`], but logs stderr at `debug!` instead of `error!` when the process
/// exits with one of `expected_exit_codes` (e.g. `SANE_STATUS_NO_DOCS` = 7 or retried
/// `SANE_STATUS_DEVICE_BUSY` = 3). The non-zero exit code is still returned as
/// [`ProcessError::NonZeroExit`].
pub(crate) async fn run_process_with_expected_exits(
    program: &str,
    args: &[String],
    working_dir: &Path,
    name: &str,
    timeout: Duration,
    expected_exit_codes: &[i32],
) -> Result<(), ProcessError> {
    debug!(name, program, args = %args.join(" "), "Running external process");

    let mut cmd = CommandWrap::with_new(program, |command| {
        command
            .args(args)
            .current_dir(working_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    });
    cmd.wrap(KillOnDrop);
    #[cfg(unix)]
    cmd.wrap(ProcessGroup::leader());
    #[cfg(windows)]
    cmd.wrap(JobObject);

    let mut child = cmd.spawn().map_err(|source| ProcessError::Spawn {
        name: name.to_string(),
        source,
    })?;
    let pid = child.id();

    let stdout_task = child.stdout().take().map(|stdout| {
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                info!("STDOUT: {line}");
            }
        })
    });

    let stderr_task = child.stderr().take().map(|stderr| {
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            let mut captured = Vec::new();
            let mut total_bytes = 0usize;
            let mut truncated = false;
            while let Ok(Some(line)) = lines.next_line().await {
                if total_bytes.saturating_add(line.len()) <= MAX_CAPTURED_STDERR_BYTES {
                    total_bytes += line.len();
                    captured.push(line);
                } else {
                    truncated = true;
                }
            }
            (captured, truncated)
        })
    });

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(source)) => {
            abort_pipe_task(stdout_task);
            abort_pipe_task(stderr_task);
            return Err(ProcessError::Spawn {
                name: name.to_string(),
                source,
            });
        }
        Err(_) => {
            error!(name, ?pid, ?timeout, "Process timed out, killing");
            kill_process_tree(child.as_mut(), pid, name).await;
            let _ = drain_pipe_task(stdout_task, name, "stdout").await;
            if let Some((stderr_lines, truncated)) =
                drain_pipe_task(stderr_task, name, "stderr").await
            {
                log_stderr(name, &stderr_lines, truncated, false);
            }
            return Err(ProcessError::Timeout {
                name: name.to_string(),
                timeout,
            });
        }
    };

    let _ = drain_pipe_task(stdout_task, name, "stdout").await;
    let stderr_output = drain_pipe_task(stderr_task, name, "stderr").await;

    debug!(name, ?pid, ?status, "Process exited");

    let log_as_debug =
        status.success() || status.code().is_some_and(|c| expected_exit_codes.contains(&c));
    if let Some((stderr_lines, truncated)) = stderr_output {
        log_stderr(name, &stderr_lines, truncated, log_as_debug);
    }

    if status.success() {
        Ok(())
    } else if let Some(code) = status.code() {
        Err(ProcessError::NonZeroExit {
            name: name.to_string(),
            code,
        })
    } else {
        Err(ProcessError::Terminated {
            name: name.to_string(),
        })
    }
}

async fn kill_process_tree(child: &mut dyn ChildWrapper, pid: Option<u32>, name: &str) {
    // On Unix, give the process group a brief SIGTERM grace window (e.g. so scanimage can abort
    // cleanly with the scanner) before escalating to SIGKILL via `start_kill()`.
    #[cfg(unix)]
    {
        const SIGTERM: i32 = 15;
        if child.signal(SIGTERM).is_ok()
            && tokio::time::timeout(GRACEFUL_TERM_TIMEOUT, child.wait())
                .await
                .is_ok()
        {
            return;
        }
    }

    if let Err(err) = child.start_kill() {
        debug!(name, ?pid, error = %err, "Failed to kill process group/tree");
    }

    if tokio::time::timeout(KILL_WAIT_TIMEOUT, child.wait())
        .await
        .is_err()
    {
        warn!(
            name,
            ?pid,
            wait_timeout = ?KILL_WAIT_TIMEOUT,
            "Killed process did not exit within grace period; continuing without blocking"
        );
    }
}

async fn drain_pipe_task<T>(
    task: Option<JoinHandle<T>>,
    name: &str,
    stream: &str,
) -> Option<T> {
    let mut handle = task?;
    match tokio::time::timeout(PIPE_DRAIN_TIMEOUT, &mut handle).await {
        Ok(Ok(val)) => Some(val),
        Ok(Err(_)) => None,
        Err(_) => {
            warn!(
                name,
                stream,
                "Timed out draining process pipe; aborting reader task"
            );
            handle.abort();
            None
        }
    }
}

fn abort_pipe_task<T>(task: Option<JoinHandle<T>>) {
    if let Some(handle) = task {
        handle.abort();
    }
}

fn log_stderr(name: &str, lines: &[String], truncated: bool, succeeded: bool) {
    for line in lines {
        if succeeded {
            debug!(name, "STDERR: {line}");
        } else {
            error!(name, "STDERR: {line}");
        }
    }
    if truncated {
        if succeeded {
            debug!(name, "STDERR output truncated at {MAX_CAPTURED_STDERR_BYTES} bytes");
        } else {
            error!(name, "STDERR output truncated at {MAX_CAPTURED_STDERR_BYTES} bytes");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_named_parameters_substitutes_all_tokens() {
        let mut params = HashMap::new();
        params.insert("Ip", "192.168.1.50".to_string());
        params.insert("OutputPath", "/tmp/out.jpg".to_string());
        assert_eq!(
            replace_named_parameters("pixma:MF220_{Ip} -> {OutputPath}", &params),
            "pixma:MF220_192.168.1.50 -> /tmp/out.jpg"
        );
    }

    #[test]
    fn replace_named_parameters_is_single_pass_and_preserves_unknown_braces() {
        let mut params = HashMap::new();
        params.insert("InputPath", "/tmp/{OutputPath}/scan.pnm".to_string());
        params.insert("OutputPath", "/tmp/real.jpg".to_string());
        assert_eq!(
            replace_named_parameters("{InputPath} -> {OutputPath} {Unknown} {unclosed", &params),
            "/tmp/{OutputPath}/scan.pnm -> /tmp/real.jpg {Unknown} {unclosed"
        );
    }
}
