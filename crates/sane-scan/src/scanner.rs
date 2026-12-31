use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;
use uuid::Uuid;
use wsd_scan::{InputSource, RetrieveImageError, RetrievedImage, ScanJob, ScanTicket};

use crate::process::{ProcessError, replace_named_parameters, run_process_with_expected_exits};
use crate::temp_guard::{TempDirGuard, TempFileGuard};

pub const DEFAULT_SANE_TIMEOUT: Duration = Duration::from_secs(180);

const JOB_EXPIRATION: Duration = Duration::from_secs(5 * 60);
/// SANE `SANE_STATUS_DEVICE_BUSY` exit code returned by `scanimage` when the scanner is still
/// settling between ADF pages or finishing a previous session (e.g. Canon `pixma` MFNP).
const SANE_EXIT_DEVICE_BUSY: i32 = 3;
/// SANE `SANE_STATUS_NO_DOCS` exit code returned by `scanimage --batch` when the ADF runs dry.
const SANE_EXIT_NO_DOCS: i32 = 7;

const DEFAULT_BUSY_RETRY_BASE_DELAY: Duration = Duration::from_millis(1500);
const DEFAULT_BUSY_RETRY_STEP: Duration = Duration::from_millis(500);
const DEFAULT_BUSY_RETRY_MAX_DELAY: Duration = Duration::from_millis(3000);
const DEFAULT_MAX_CONSECUTIVE_BUSY_RETRIES: u32 = 5;

#[derive(Debug, Clone, Copy)]
struct BusyRetryPolicy {
    base_delay: Duration,
    step: Duration,
    max_delay: Duration,
    max_consecutive_retries: u32,
}

impl Default for BusyRetryPolicy {
    fn default() -> Self {
        Self {
            base_delay: DEFAULT_BUSY_RETRY_BASE_DELAY,
            step: DEFAULT_BUSY_RETRY_STEP,
            max_delay: DEFAULT_BUSY_RETRY_MAX_DELAY,
            max_consecutive_retries: DEFAULT_MAX_CONSECUTIVE_BUSY_RETRIES,
        }
    }
}

impl BusyRetryPolicy {
    fn delay_for(self, retry_index: u32) -> Duration {
        let extra = self.step.saturating_mul(retry_index);
        self.base_delay.saturating_add(extra).min(self.max_delay)
    }
}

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
    busy_retry: BusyRetryPolicy,
}

impl SaneScanner {
    pub fn new(options: Option<SaneOptions>) -> Self {
        Self {
            options,
            jobs: Mutex::new(HashMap::new()),
            next_job_id: std::sync::atomic::AtomicU32::new(1),
            busy_retry: BusyRetryPolicy::default(),
        }
    }

    #[cfg(test)]
    fn with_busy_retry(mut self, policy: BusyRetryPolicy) -> Self {
        self.busy_retry = policy;
        self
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
                let path =
                    run_single_scan(sane_opts, scan_service_address, &ticket, self.busy_retry)
                        .await?;
                Ok(RetrievedImage::File(path))
            }
            Action::RunBatch(ticket) => {
                let mut files = match run_batch_scan(
                    sane_opts,
                    scan_service_address,
                    &ticket,
                    self.busy_retry,
                )
                .await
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
    busy_retry: BusyRetryPolicy,
) -> Result<PathBuf> {
    let temp_dir = std::env::temp_dir();
    let program = sane_opts.command.as_deref().unwrap_or("scanimage");
    let timeout = if sane_opts.timeout.is_zero() {
        DEFAULT_SANE_TIMEOUT
    } else {
        sane_opts.timeout
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let mut busy_attempt: u32 = 0;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ProcessError::Timeout {
                name: "Sane".to_string(),
                timeout,
            }
            .into());
        }

        let output_guard =
            TempFileGuard::new(temp_dir.join(format!("scan-sane-image-{}", Uuid::new_v4())));
        let mut args = build_common_args(sane_opts, scan_service_address, ticket);
        args.push("--output-file".to_string());
        args.push(output_guard.path().to_string_lossy().into_owned());
        args.extend(sane_opts.args.iter().cloned());

        match run_process_with_expected_exits(
            program,
            &args,
            &temp_dir,
            "Sane",
            remaining,
            &[SANE_EXIT_DEVICE_BUSY],
        )
        .await
        {
            Ok(()) => return Ok(output_guard.into_path()),
            Err(ProcessError::NonZeroExit {
                code: SANE_EXIT_DEVICE_BUSY,
                ..
            }) if busy_attempt < busy_retry.max_consecutive_retries => {
                drop(output_guard);
                let delay = busy_retry.delay_for(busy_attempt);
                busy_attempt += 1;
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left <= delay {
                    return Err(ProcessError::Timeout {
                        name: "Sane".to_string(),
                        timeout,
                    }
                    .into());
                }
                warn!(
                    attempt = busy_attempt,
                    max_attempts = busy_retry.max_consecutive_retries,
                    delay_ms = delay.as_millis() as u64,
                    "SANE scan returned SANE_STATUS_DEVICE_BUSY (exit code 3); retrying"
                );
                tokio::time::sleep(delay).await;
            }
            Err(err) => return Err(err.into()),
        }
    }
}

async fn run_batch_scan(
    sane_opts: &SaneOptions,
    scan_service_address: &str,
    ticket: &ScanTicket,
    busy_retry: BusyRetryPolicy,
) -> Result<VecDeque<PathBuf>> {
    let temp_dir = std::env::temp_dir();
    let program = sane_opts.command.as_deref().unwrap_or("scanimage");
    let timeout = if sane_opts.timeout.is_zero() {
        DEFAULT_SANE_TIMEOUT
    } else {
        sane_opts.timeout
    };
    let deadline = tokio::time::Instant::now() + timeout;

    let mut collected: Vec<TempFileGuard> = Vec::new();
    let mut consecutive_busy_without_progress: u32 = 0;

    loop {
        let remaining_count = if ticket.images_to_transfer > 0 {
            let rem = ticket.images_to_transfer.saturating_sub(collected.len() as u32);
            if rem == 0 {
                break;
            }
            Some(rem)
        } else {
            None
        };

        let remaining_time = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining_time.is_zero() {
            if !collected.is_empty() {
                warn!(
                    collected = collected.len(),
                    "SANE batch scan reached timeout after collecting partial pages; returning scanned pages"
                );
                break;
            }
            return Err(ProcessError::Timeout {
                name: "Sane".to_string(),
                timeout,
            }
            .into());
        }

        let batch_dir = temp_dir.join(format!("scan-sane-batch-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&batch_dir)
            .await
            .with_context(|| format!("Failed to create SANE batch dir {}", batch_dir.display()))?;
        let mut batch_guard = TempDirGuard::new(batch_dir.clone());

        let pattern = batch_dir.join("page-%04d");
        let mut args = build_common_args(sane_opts, scan_service_address, ticket);
        args.push(format!("--batch={}", pattern.to_string_lossy()));
        if let Some(count) = remaining_count {
            args.push(format!("--batch-count={count}"));
        }
        args.extend(sane_opts.args.iter().cloned());

        let run_result = run_process_with_expected_exits(
            program,
            &args,
            &batch_dir,
            "Sane",
            remaining_time,
            &[SANE_EXIT_NO_DOCS, SANE_EXIT_DEVICE_BUSY],
        )
        .await;

        let detach_result = match &run_result {
            Ok(())
            | Err(ProcessError::NonZeroExit {
                code: SANE_EXIT_NO_DOCS | SANE_EXIT_DEVICE_BUSY,
                ..
            }) => Some(collect_and_detach_batch_files(&batch_dir, &temp_dir).await),
            Err(_) => None,
        };

        let _ = tokio::fs::remove_dir_all(&batch_dir).await;
        batch_guard.disarm();

        match run_result {
            Ok(()) => {
                collected.extend(detach_result.unwrap()?);
                break;
            }
            Err(ProcessError::NonZeroExit {
                code: SANE_EXIT_NO_DOCS,
                ..
            }) => {
                collected.extend(detach_result.unwrap()?);
                debug!("SANE batch scan ended with SANE_STATUS_NO_DOCS (exit code 7)");
                break;
            }
            Err(ProcessError::NonZeroExit {
                code: SANE_EXIT_DEVICE_BUSY,
                ..
            }) => {
                let batch_pages = detach_result.unwrap()?;
                let new_pages = batch_pages.len();
                collected.extend(batch_pages);

                if ticket.images_to_transfer > 0
                    && collected.len() >= ticket.images_to_transfer as usize
                {
                    break;
                }

                let delay = if new_pages > 0 {
                    consecutive_busy_without_progress = 0;
                    busy_retry.delay_for(0)
                } else {
                    if consecutive_busy_without_progress >= busy_retry.max_consecutive_retries {
                        if !collected.is_empty() {
                            warn!(
                                collected = collected.len(),
                                retries = consecutive_busy_without_progress,
                                "SANE remained busy (exit code 3) with no additional pages; returning already-scanned pages"
                            );
                            break;
                        }
                        return Err(run_result.unwrap_err().into());
                    }
                    consecutive_busy_without_progress += 1;
                    busy_retry.delay_for(consecutive_busy_without_progress)
                };

                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left <= delay {
                    if !collected.is_empty() {
                        warn!(
                            collected = collected.len(),
                            "SANE batch scan timeout reached before Device busy retry; returning already-scanned pages"
                        );
                        break;
                    }
                    return Err(ProcessError::Timeout {
                        name: "Sane".to_string(),
                        timeout,
                    }
                    .into());
                }

                warn!(
                    new_pages,
                    total_pages = collected.len(),
                    consecutive_busy = consecutive_busy_without_progress,
                    delay_ms = delay.as_millis() as u64,
                    "SANE batch scan interrupted by SANE_STATUS_DEVICE_BUSY (exit code 3); resuming after settle delay"
                );
                tokio::time::sleep(delay).await;
            }
            Err(err) => return Err(err.into()),
        }
    }

    let files: VecDeque<PathBuf> = collected.into_iter().map(TempFileGuard::into_path).collect();
    debug!(count = files.len(), "Collected SANE batch pages");
    Ok(files)
}

async fn collect_and_detach_batch_files(
    batch_dir: &Path,
    temp_dir: &Path,
) -> Result<Vec<TempFileGuard>> {
    let mut entries = Vec::new();
    let mut dir = tokio::fs::read_dir(batch_dir)
        .await
        .with_context(|| format!("Failed to read SANE batch dir {}", batch_dir.display()))?;
    while let Some(entry) = dir.next_entry().await.unwrap_or(None) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("part") {
            continue;
        }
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

    Ok(guards)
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

    fn fast_busy_retry() -> BusyRetryPolicy {
        BusyRetryPolicy {
            base_delay: Duration::from_millis(5),
            step: Duration::from_millis(5),
            max_delay: Duration::from_millis(15),
            max_consecutive_retries: 3,
        }
    }

    fn write_executable_script(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(path, perms).unwrap();
        }
    }

    #[tokio::test]
    async fn sane_scanner_adf_batch_resumes_after_device_busy_and_ignores_part_files() {
        let dir = tempfile::tempdir().unwrap();
        let fake_scanimage = dir.path().join("fake-scanimage.sh");
        let counter_file = dir.path().join("counter");
        let calls_log = dir.path().join("calls.log");
        // Call 1: scans page 1, leaves a .part file for page 2, exits 3 (Device busy)
        // Call 2: still busy with 0 pages, exits 3
        // Call 3: scans page 2, exits 3 (Device busy right after page 2)
        // Call 4: ADF empty, exits 7 (SANE_STATUS_NO_DOCS)
        let script = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> {calls}\n\
             n=0\n\
             [ -f {cnt} ] && n=$(cat {cnt})\n\
             n=$((n + 1))\n\
             echo \"$n\" > {cnt}\n\
             if [ \"$n\" -eq 1 ]; then\n\
               printf 'page1' > page-0001\n\
               printf 'partial' > page-0002.part\n\
               exit 3\n\
             elif [ \"$n\" -eq 2 ]; then\n\
               exit 3\n\
             elif [ \"$n\" -eq 3 ]; then\n\
               printf 'page2' > page-0001\n\
               exit 3\n\
             else\n\
               exit 7\n\
             fi\n",
            calls = calls_log.to_string_lossy(),
            cnt = counter_file.to_string_lossy(),
        );
        write_executable_script(&fake_scanimage, &script);

        let scanner = SaneScanner::new(Some(SaneOptions {
            device: "pixma:MF220_{Ip}".to_string(),
            command: Some(fake_scanimage.to_string_lossy().into_owned()),
            args: vec![],
            format: Some("pnm".to_string()),
            timeout: Duration::from_secs(30),
        }))
        .with_busy_retry(fast_busy_retry());

        let ticket = ScanTicket {
            input_source: Some(InputSource::Adf),
            images_to_transfer: 0,
            ..ScanTicket::default()
        };
        let job = scanner.create_scan_job(&ticket);

        let RetrievedImage::File(p1) = scanner
            .retrieve_image("http://192.168.8.20:80/wsd/scan", &job)
            .await
            .unwrap()
        else {
            panic!("expected page 1");
        };
        assert_eq!(std::fs::read(&p1).unwrap(), b"page1");
        let _ = std::fs::remove_file(&p1);

        let RetrievedImage::File(p2) = scanner
            .retrieve_image("http://192.168.8.20:80/wsd/scan", &job)
            .await
            .unwrap()
        else {
            panic!("expected page 2");
        };
        assert_eq!(std::fs::read(&p2).unwrap(), b"page2");
        let _ = std::fs::remove_file(&p2);

        assert_eq!(
            scanner
                .retrieve_image("http://192.168.8.20:80/wsd/scan", &job)
                .await
                .unwrap(),
            RetrievedImage::NoMoreImages
        );

        let logged = std::fs::read_to_string(&calls_log).unwrap();
        assert_eq!(logged.lines().count(), 4);
    }

    #[tokio::test]
    async fn sane_scanner_adf_batch_respects_remaining_batch_count_after_device_busy() {
        let dir = tempfile::tempdir().unwrap();
        let fake_scanimage = dir.path().join("fake-scanimage.sh");
        let counter_file = dir.path().join("counter");
        let calls_log = dir.path().join("calls.log");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> {calls}\n\
             n=0\n\
             [ -f {cnt} ] && n=$(cat {cnt})\n\
             n=$((n + 1))\n\
             echo \"$n\" > {cnt}\n\
             if [ \"$n\" -eq 1 ]; then\n\
               printf 'page1' > page-0001\n\
               exit 3\n\
             else\n\
               printf 'page2' > page-0001\n\
               exit 0\n\
             fi\n",
            calls = calls_log.to_string_lossy(),
            cnt = counter_file.to_string_lossy(),
        );
        write_executable_script(&fake_scanimage, &script);

        let scanner = SaneScanner::new(Some(SaneOptions {
            device: "pixma:MF220_{Ip}".to_string(),
            command: Some(fake_scanimage.to_string_lossy().into_owned()),
            args: vec![],
            format: Some("pnm".to_string()),
            timeout: Duration::from_secs(30),
        }))
        .with_busy_retry(fast_busy_retry());

        let ticket = ScanTicket {
            input_source: Some(InputSource::Adf),
            images_to_transfer: 2,
            ..ScanTicket::default()
        };
        let job = scanner.create_scan_job(&ticket);

        let RetrievedImage::File(p1) = scanner
            .retrieve_image("http://192.168.8.20:80/wsd/scan", &job)
            .await
            .unwrap()
        else {
            panic!("expected page 1");
        };
        assert_eq!(std::fs::read(&p1).unwrap(), b"page1");
        let _ = std::fs::remove_file(&p1);

        let RetrievedImage::File(p2) = scanner
            .retrieve_image("http://192.168.8.20:80/wsd/scan", &job)
            .await
            .unwrap()
        else {
            panic!("expected page 2");
        };
        assert_eq!(std::fs::read(&p2).unwrap(), b"page2");
        let _ = std::fs::remove_file(&p2);

        let logged = std::fs::read_to_string(&calls_log).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("--batch-count=2"));
        assert!(lines[1].contains("--batch-count=1"));
    }

    #[tokio::test]
    async fn sane_scanner_adf_batch_preserves_scanned_pages_or_errors_when_permanently_busy() {
        let dir = tempfile::tempdir().unwrap();

        // Case 1: always busy with 0 pages -> fails with exit code 3 after retries
        let always_busy = dir.path().join("always-busy.sh");
        write_executable_script(&always_busy, "#!/bin/sh\nexit 3\n");
        let scanner_fail = SaneScanner::new(Some(SaneOptions {
            device: "pixma:MF220_{Ip}".to_string(),
            command: Some(always_busy.to_string_lossy().into_owned()),
            args: vec![],
            format: Some("pnm".to_string()),
            timeout: Duration::from_secs(30),
        }))
        .with_busy_retry(fast_busy_retry());

        let ticket = ScanTicket {
            input_source: Some(InputSource::Adf),
            images_to_transfer: 0,
            ..ScanTicket::default()
        };
        let job_fail = scanner_fail.create_scan_job(&ticket);
        let err = scanner_fail
            .retrieve_image("http://192.168.8.20:80/wsd/scan", &job_fail)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Sane exit code: 3"));

        // Case 2: scans page 1, then always busy -> preserves page 1 instead of discarding it
        let one_then_busy = dir.path().join("one-then-busy.sh");
        let counter_file = dir.path().join("counter");
        let script = format!(
            "#!/bin/sh\n\
             if [ ! -f {cnt} ]; then\n\
               echo 1 > {cnt}\n\
               printf 'page1' > page-0001\n\
             fi\n\
             exit 3\n",
            cnt = counter_file.to_string_lossy(),
        );
        write_executable_script(&one_then_busy, &script);
        let scanner_partial = SaneScanner::new(Some(SaneOptions {
            device: "pixma:MF220_{Ip}".to_string(),
            command: Some(one_then_busy.to_string_lossy().into_owned()),
            args: vec![],
            format: Some("pnm".to_string()),
            timeout: Duration::from_secs(30),
        }))
        .with_busy_retry(fast_busy_retry());

        let job_partial = scanner_partial.create_scan_job(&ticket);
        let RetrievedImage::File(p1) = scanner_partial
            .retrieve_image("http://192.168.8.20:80/wsd/scan", &job_partial)
            .await
            .unwrap()
        else {
            panic!("expected preserved page 1");
        };
        assert_eq!(std::fs::read(&p1).unwrap(), b"page1");
        let _ = std::fs::remove_file(&p1);
        assert_eq!(
            scanner_partial
                .retrieve_image("http://192.168.8.20:80/wsd/scan", &job_partial)
                .await
                .unwrap(),
            RetrievedImage::NoMoreImages
        );
    }

    #[tokio::test]
    async fn sane_scanner_single_scan_retries_transient_device_busy() {
        let dir = tempfile::tempdir().unwrap();
        let fake_scanimage = dir.path().join("fake-single.sh");
        let counter_file = dir.path().join("counter");
        let script = format!(
            "#!/bin/sh\n\
             out=\"\"\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"--output-file\" ]; then\n\
                 shift\n\
                 out=\"$1\"\n\
               fi\n\
               shift\n\
             done\n\
             if [ ! -f {cnt} ]; then\n\
               echo 1 > {cnt}\n\
               exit 3\n\
             fi\n\
             printf 'flatbed-page' > \"$out\"\n\
             exit 0\n",
            cnt = counter_file.to_string_lossy(),
        );
        write_executable_script(&fake_scanimage, &script);

        let scanner = SaneScanner::new(Some(SaneOptions {
            device: "pixma:MF220_{Ip}".to_string(),
            command: Some(fake_scanimage.to_string_lossy().into_owned()),
            args: vec![],
            format: Some("pnm".to_string()),
            timeout: Duration::from_secs(30),
        }))
        .with_busy_retry(fast_busy_retry());

        let job = scanner.create_scan_job(&ScanTicket::default());
        let RetrievedImage::File(path) = scanner
            .retrieve_image("http://192.168.8.20:80/wsd/scan", &job)
            .await
            .unwrap()
        else {
            panic!("expected single scan file");
        };
        assert_eq!(std::fs::read(&path).unwrap(), b"flatbed-page");
        let _ = std::fs::remove_file(&path);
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
