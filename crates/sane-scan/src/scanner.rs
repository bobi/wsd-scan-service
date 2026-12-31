use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use tokio_util::sync::CancellationToken;
use tracing::debug;
use url::Url;
use uuid::Uuid;
use wsd_scan::{InputSource, RetrieveImageError, RetrievedImage, ScanJob, ScanTicket};

use crate::process::{ProcessError, replace_named_parameters, run_process};
use crate::temp_guard::{TempDirGuard, TempFileGuard};

pub const DEFAULT_SANE_TIMEOUT: Duration = Duration::from_secs(180);

const JOB_EXPIRATION: Duration = Duration::from_secs(5 * 60);
/// SANE `SANE_STATUS_NO_DOCS` exit code returned by `scanimage --batch` when the ADF runs dry.
const SANE_EXIT_NO_DOCS: i32 = 7;

/// Narrow runtime configuration for [`SaneScanner`] (decoupled from daemon converter config).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaneOptions {
    pub device: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub format: Option<String>,
    pub timeout: Duration,
}

impl SaneOptions {
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            command: None,
            args: Vec::new(),
            format: None,
            timeout: DEFAULT_SANE_TIMEOUT,
        }
    }
}

struct PendingSaneJob {
    ticket: ScanTicket,
    expires_at: Instant,
    is_batch: bool,
    scanned: bool,
    pending_files: VecDeque<PathBuf>,
}

impl PendingSaneJob {
    fn cleanup_unclaimed(&mut self) {
        for path in self.pending_files.drain(..) {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for PendingSaneJob {
    fn drop(&mut self) {
        self.cleanup_unclaimed();
    }
}

pub struct SaneScanner {
    options: Option<SaneOptions>,
    jobs: Mutex<HashMap<String, PendingSaneJob>>,
    next_job_id: std::sync::atomic::AtomicU32,
}

impl SaneScanner {
    pub fn new(options: Option<SaneOptions>) -> Self {
        Self {
            options,
            jobs: Mutex::new(HashMap::new()),
            next_job_id: std::sync::atomic::AtomicU32::new(1),
        }
    }

    pub fn create_scan_job(&self, ticket: &ScanTicket) -> ScanJob {
        let token = Uuid::new_v4().to_string();
        let job_id = self
            .next_job_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let is_batch = ticket.input_source.as_ref().is_some_and(InputSource::is_adf);
        let images_to_transfer = if is_batch {
            ticket.images_to_transfer
        } else {
            1
        };

        let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
        guard.insert(
            token.clone(),
            PendingSaneJob {
                ticket: ticket.clone(),
                expires_at: Instant::now() + JOB_EXPIRATION,
                is_batch,
                scanned: false,
                pending_files: VecDeque::new(),
            },
        );

        ScanJob {
            job_id,
            job_token: token,
            images_to_transfer,
            document_format: None,
            image_converter: ticket.image_converter.clone(),
        }
    }

    pub fn cancel_scan_job(&self, scan_job: &ScanJob) {
        let removed = {
            let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
            guard.remove(&scan_job.job_token)
        };
        drop(removed);
    }

    pub fn sweep_expired(&self) {
        let expired = self.take_expired_files();
        for path in expired {
            let _ = std::fs::remove_file(path);
        }
    }

    fn take_expired_files(&self) -> Vec<PathBuf> {
        let now = Instant::now();
        let mut files = Vec::new();
        let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
        guard.retain(|_, job| {
            if job.expires_at > now {
                true
            } else {
                files.extend(job.pending_files.drain(..));
                false
            }
        });
        files
    }

    pub async fn run_expiration_loop(self: std::sync::Arc<Self>, cancel: CancellationToken) {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(10)) => {
                    for path in self.take_expired_files() {
                        let _ = tokio::fs::remove_file(path).await;
                    }
                }
            }
        }
    }

    pub async fn retrieve_image(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
    ) -> std::result::Result<RetrievedImage, RetrieveImageError> {
        let Some(sane_opts) = &self.options else {
            return Err(RetrieveImageError::Other(anyhow!(
                "Sane device is not configured"
            )));
        };
        if sane_opts.device.trim().is_empty() {
            return Err(RetrieveImageError::Other(anyhow!(
                "Sane device is not configured"
            )));
        }

        enum Action {
            ReturnFile(PathBuf),
            NoMoreImages,
            RunSingle(ScanTicket),
            RunBatch(ScanTicket),
        }

        let action = {
            let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
            let Some(job) = guard.get_mut(&scan_job.job_token) else {
                return Err(RetrieveImageError::JobAlreadyClosed(anyhow!(
                    "Scan job not found"
                )));
            };

            if job.scanned {
                if let Some(next_file) = job.pending_files.pop_front() {
                    Action::ReturnFile(next_file)
                } else {
                    guard.remove(&scan_job.job_token);
                    Action::NoMoreImages
                }
            } else if job.is_batch {
                Action::RunBatch(job.ticket.clone())
            } else {
                let removed = guard.remove(&scan_job.job_token).unwrap();
                Action::RunSingle(removed.ticket.clone())
            }
        };

        match action {
            Action::ReturnFile(path) => Ok(RetrievedImage::File(path)),
            Action::NoMoreImages => Ok(RetrievedImage::NoMoreImages),
            Action::RunSingle(ticket) => {
                let path = run_single_scan(sane_opts, scan_service_address, &ticket).await?;
                Ok(RetrievedImage::File(path))
            }
            Action::RunBatch(ticket) => {
                let mut files = match run_batch_scan(sane_opts, scan_service_address, &ticket).await
                {
                    Ok(res) => res,
                    Err(err) => {
                        let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
                        guard.remove(&scan_job.job_token);
                        return Err(RetrieveImageError::Other(err));
                    }
                };

                let Some(first) = files.pop_front() else {
                    let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
                    guard.remove(&scan_job.job_token);
                    return Ok(RetrievedImage::NoMoreImages);
                };

                let cancelled_files = {
                    let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
                    if let Some(job) = guard.get_mut(&scan_job.job_token) {
                        job.scanned = true;
                        job.pending_files = files;
                        None
                    } else {
                        Some(files)
                    }
                };
                if let Some(orphans) = cancelled_files {
                    let _ = tokio::fs::remove_file(&first).await;
                    for p in orphans {
                        let _ = tokio::fs::remove_file(p).await;
                    }
                    Err(RetrieveImageError::JobAlreadyClosed(anyhow!(
                        "Scan job was cancelled"
                    )))
                } else {
                    Ok(RetrievedImage::File(first))
                }
            }
        }
    }
}

fn build_common_args(
    sane_opts: &SaneOptions,
    scan_service_address: &str,
    ticket: &ScanTicket,
) -> Vec<String> {
    let mut params = HashMap::new();
    params.insert("Ip", extract_device_address(scan_service_address));
    let device = replace_named_parameters(&sane_opts.device, &params);

    let mode = match ticket.content_type.trim() {
        "Photo" | "Color" | "color" => "Color",
        "Gray" | "gray" | "Grayscale" | "grayscale" | "BW" | "bw" | "B&W" | "b&w" => "Gray",
        "Lineart" | "lineart" => "Lineart",
        other => other,
    };
    let source = ticket
        .input_source
        .as_ref()
        .map(InputSource::as_sane_str)
        .unwrap_or("Flatbed");
    let format = sane_opts.format.as_deref().unwrap_or(match ticket.format.as_str() {
        "png" => "png",
        "jfif" => "jpeg",
        "tiff" => "tiff",
        other => other,
    });

    vec![
        "--device".to_string(),
        device,
        "--resolution".to_string(),
        format!("{}dpi", ticket.resolution),
        "--mode".to_string(),
        mode.to_string(),
        "--source".to_string(),
        source.to_string(),
        "--format".to_string(),
        format.to_string(),
    ]
}

async fn run_single_scan(
    sane_opts: &SaneOptions,
    scan_service_address: &str,
    ticket: &ScanTicket,
) -> Result<PathBuf> {
    let temp_dir = std::env::temp_dir();
    let output_guard = TempFileGuard::new(temp_dir.join(format!("scan-sane-image-{}", Uuid::new_v4())));

    let mut args = build_common_args(sane_opts, scan_service_address, ticket);
    args.push("--output-file".to_string());
    args.push(output_guard.path().to_string_lossy().into_owned());
    args.extend(sane_opts.args.iter().cloned());

    let program = sane_opts.command.as_deref().unwrap_or("scanimage");
    let timeout = if sane_opts.timeout.is_zero() {
        DEFAULT_SANE_TIMEOUT
    } else {
        sane_opts.timeout
    };

    run_process(program, &args, &temp_dir, "Sane", timeout).await?;
    Ok(output_guard.into_path())
}

async fn run_batch_scan(
    sane_opts: &SaneOptions,
    scan_service_address: &str,
    ticket: &ScanTicket,
) -> Result<VecDeque<PathBuf>> {
    let temp_dir = std::env::temp_dir();
    let batch_dir = temp_dir.join(format!("scan-sane-batch-{}", Uuid::new_v4()));
    tokio::fs::create_dir_all(&batch_dir)
        .await
        .with_context(|| format!("Failed to create SANE batch dir {}", batch_dir.display()))?;
    let mut batch_guard = TempDirGuard::new(batch_dir.clone());

    let pattern = batch_dir.join("page-%04d");
    let mut args = build_common_args(sane_opts, scan_service_address, ticket);
    args.push(format!("--batch={}", pattern.to_string_lossy()));
    if ticket.images_to_transfer > 0 {
        args.push(format!("--batch-count={}", ticket.images_to_transfer));
    }
    args.extend(sane_opts.args.iter().cloned());

    let program = sane_opts.command.as_deref().unwrap_or("scanimage");
    let timeout = if sane_opts.timeout.is_zero() {
        DEFAULT_SANE_TIMEOUT
    } else {
        sane_opts.timeout
    };

    match run_process(program, &args, &batch_dir, "Sane", timeout).await {
        Ok(()) => {}
        Err(ProcessError::NonZeroExit {
            code: SANE_EXIT_NO_DOCS,
            ..
        }) => {
            debug!("SANE batch scan ended with SANE_STATUS_NO_DOCS (exit code 7)");
        }
        Err(err) => {
            let _ = tokio::fs::remove_dir_all(&batch_dir).await;
            batch_guard.disarm();
            return Err(err.into());
        }
    }

    // Move pages out of batch_dir into standalone temp files so batch_dir can be removed immediately
    // even while background conversion is still running.
    let files = collect_and_detach_batch_files(&batch_dir, &temp_dir).await;
    let _ = tokio::fs::remove_dir_all(&batch_dir).await;
    batch_guard.disarm();
    let files = files?;
    debug!(count = files.len(), "Collected SANE batch pages");
    Ok(files)
}

async fn collect_and_detach_batch_files(
    batch_dir: &Path,
    temp_dir: &Path,
) -> Result<VecDeque<PathBuf>> {
    let mut entries = Vec::new();
    let mut dir = tokio::fs::read_dir(batch_dir)
        .await
        .with_context(|| format!("Failed to read SANE batch dir {}", batch_dir.display()))?;
    while let Some(entry) = dir.next_entry().await.unwrap_or(None) {
        let path = entry.path();
        let Ok(meta) = tokio::fs::metadata(&path).await else {
            continue;
        };
        if meta.is_file() && meta.len() > 0 {
            entries.push(path);
        }
    }
    entries.sort();

    let mut guards: Vec<TempFileGuard> = Vec::with_capacity(entries.len());
    for src in entries {
        let dst = temp_dir.join(format!("scan-sane-image-{}", Uuid::new_v4()));
        tokio::fs::rename(&src, &dst).await.with_context(|| {
            format!(
                "Failed to detach SANE batch page {} to {}",
                src.display(),
                dst.display()
            )
        })?;
        guards.push(TempFileGuard::new(dst));
    }

    Ok(guards.into_iter().map(TempFileGuard::into_path).collect())
}

pub fn extract_device_address(address: &str) -> String {
    if let Ok(url) = Url::parse(address)
        && let Some(host) = url.host()
    {
        return match host {
            url::Host::Ipv6(v6) => v6.to_string(),
            url::Host::Ipv4(v4) => v4.to_string(),
            url::Host::Domain(d) => d.to_string(),
        };
    }

    let trimmed = address
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.to_string();
    }

    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sane_scanner_job_lifecycle_and_errors() {
        let scanner = SaneScanner::new(Some(SaneOptions {
            device: "pixma:test_{Ip}".to_string(),
            command: None,
            args: vec![],
            format: None,
            timeout: Duration::from_secs(30),
        }));

        let job = scanner.create_scan_job(&ScanTicket::default());
        assert!(job.job_id > 0);
        assert!(!job.job_token.is_empty());
        assert_eq!(job.images_to_transfer, 1);

        scanner.cancel_scan_job(&job);
        let err = scanner
            .retrieve_image("http://192.168.1.50/wsd/scan", &job)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Scan job not found"));

        let unconfigured = SaneScanner::new(None);
        let job2 = unconfigured.create_scan_job(&ScanTicket::default());
        let err2 = unconfigured
            .retrieve_image("http://192.168.1.50/wsd/scan", &job2)
            .await
            .unwrap_err();
        assert!(err2.to_string().contains("not configured"));
    }

    #[tokio::test]
    async fn sane_scanner_adf_batch_returns_all_pages_then_no_images_available() {
        let dir = tempfile::tempdir().unwrap();
        let fake_scanimage = dir.path().join("fake-scanimage.sh");
        let calls_log = dir.path().join("calls.log");
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> {:?}\nprintf 'page1' > page-0001\nprintf 'page2' > page-0002\nexit 7\n",
            calls_log.to_string_lossy()
        );
        std::fs::write(&fake_scanimage, script).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&fake_scanimage).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_scanimage, perms).unwrap();
        }
        let scanner = SaneScanner::new(Some(SaneOptions {
            device: "pixma:MF220_{Ip}".to_string(),
            command: Some(fake_scanimage.to_string_lossy().into_owned()),
            args: vec![],
            format: Some("pnm".to_string()),
            timeout: Duration::from_secs(30),
        }));

        let ticket = ScanTicket {
            input_source: Some(InputSource::Adf),
            images_to_transfer: 0,
            ..ScanTicket::default()
        };
        let job = scanner.create_scan_job(&ticket);
        assert_eq!(job.images_to_transfer, 0);

        let RetrievedImage::File(p1) = scanner
            .retrieve_image("http://192.168.8.20:80/wsd/scan", &job)
            .await
            .unwrap()
        else {
            panic!("expected first batch page");
        };
        assert_eq!(std::fs::read(&p1).unwrap(), b"page1");
        let _ = std::fs::remove_file(&p1);

        let RetrievedImage::File(p2) = scanner
            .retrieve_image("http://192.168.8.20:80/wsd/scan", &job)
            .await
            .unwrap()
        else {
            panic!("expected second batch page");
        };
        assert_eq!(std::fs::read(&p2).unwrap(), b"page2");
        let _ = std::fs::remove_file(&p2);

        let end = scanner
            .retrieve_image("http://192.168.8.20:80/wsd/scan", &job)
            .await
            .unwrap();
        assert_eq!(end, RetrievedImage::NoMoreImages);

        let logged = std::fs::read_to_string(&calls_log).unwrap();
        assert_eq!(logged.lines().count(), 1);
        assert!(logged.contains("--source Automatic Document Feeder"));
        assert!(logged.contains("--batch="));
        let batch_arg = logged
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("--batch="))
            .unwrap();
        let batch_dir = Path::new(batch_arg).parent().unwrap();
        assert!(!batch_dir.exists());
    }

    #[test]
    fn extract_device_address_normalizes_ipv4_and_ipv6_without_brackets() {
        assert_eq!(
            extract_device_address("http://192.168.8.20:80/wsd/scan"),
            "192.168.8.20"
        );
        assert_eq!(
            extract_device_address("http://[2001:0db8::10]:80/wsd/scan"),
            "2001:db8::10"
        );
        assert_eq!(extract_device_address("[2001:0db8::10]"), "2001:db8::10");
        assert_eq!(extract_device_address("2001:db8::10"), "2001:db8::10");
    }
}
