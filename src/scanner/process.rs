use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tracing::{debug, error, info};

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

pub(crate) fn replace_named_parameters(template: &str, parameters: &HashMap<&str, String>) -> String {
    let mut out = template.to_string();
    for (key, value) in parameters {
        out = out.replace(&format!("{{{key}}}"), value);
    }
    out
}

/// Runs an external process, logging stdout/stderr and killing it on timeout.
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
            while let Ok(Some(line)) = lines.next_line().await {
                error!("STDERR: {line}");
            }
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
            if let Some(t) = stderr_task {
                let _ = t.await;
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
    if let Some(t) = stderr_task {
        let _ = t.await;
    }

    debug!(name, ?status, "Process exited");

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
}
