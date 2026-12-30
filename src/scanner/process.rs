use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tracing::{debug, error, info};

const MAX_CAPTURED_STDERR_BYTES: usize = 64 * 1024;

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

/// Performs single-pass `{Key}` template substitution without re-expanding substituted values.
pub(crate) fn replace_named_parameters(template: &str, parameters: &HashMap<&str, String>) -> String {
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

/// Runs an external process, logging stdout and stderr (at `debug!` on success, `error!` on
/// failure/timeout), and killing it on timeout.
pub async fn run_process(
    program: &str,
    args: &[String],
    working_dir: &Path,
    name: &str,
    timeout: Duration,
) -> Result<(), ProcessError> {
    debug!(name, program, args = %args.join(" "), "Running external process");

    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(working_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|source| ProcessError::Spawn {
        name: name.to_string(),
        source,
    })?;

    let stdout_task = child.stdout.take().map(|stdout| {
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                info!("STDOUT: {line}");
            }
        })
    });

    let stderr_task = child.stderr.take().map(|stderr| {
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
            return Err(ProcessError::Spawn {
                name: name.to_string(),
                source,
            });
        }
        Err(_) => {
            error!(name, ?timeout, "Process timed out, killing");
            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(t) = stdout_task {
                let _ = t.await;
            }
            if let Some(t) = stderr_task
                && let Ok((stderr_lines, truncated)) = t.await
            {
                log_stderr(name, &stderr_lines, truncated, false);
            }
            return Err(ProcessError::Timeout {
                name: name.to_string(),
                timeout,
            });
        }
    };

    if let Some(t) = stdout_task {
        let _ = t.await;
    }
    let stderr_output = match stderr_task {
        Some(t) => t.await.ok(),
        None => None,
    };

    debug!(name, ?status, "Process exited");

    if let Some((stderr_lines, truncated)) = stderr_output {
        log_stderr(name, &stderr_lines, truncated, status.success());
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
