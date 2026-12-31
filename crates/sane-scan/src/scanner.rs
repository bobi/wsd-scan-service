use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use uuid::Uuid;
pub use wsd_scan::extract_device_address;
use wsd_scan::{InputSource, RetrieveImageError, RetrievedImage, ScanJob, ScanTicket};

use crate::process::{ProcessError, replace_named_parameters, run_process_with_expected_exits};
use crate::temp_guard::{TempDirGuard, TempFileGuard};

pub const DEFAULT_SANE_TIMEOUT: Duration = Duration::from_secs(180);

const JOB_EXPIRATION: Duration = Duration::from_secs(5 * 60);
const BATCH_POLL_INTERVAL: Duration = Duration::from_millis(150);
const BATCH_STREAM_CAPACITY: usize = 4;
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

struct BatchStream {
    rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Result<PathBuf>>>>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl BatchStream {
    fn abort_and_drain(&mut self) -> Vec<PathBuf> {
        self.cancel.cancel();
        self.task.abort();
        let mut leftovers = Vec::new();
        if let Ok(mut rx) = self.rx.try_lock() {
            rx.close();
            while let Ok(item) = rx.try_recv() {
                if let Ok(path) = item {
                    leftovers.push(path);
                }
            }
        }
        leftovers
    }
}

impl Drop for BatchStream {
    fn drop(&mut self) {
        for path in self.abort_and_drain() {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct PendingSaneJob {
    ticket: ScanTicket,
    expires_at: Instant,
    is_batch: bool,
    batch_stream: Option<BatchStream>,
}

impl PendingSaneJob {
    fn take_unclaimed_files(&mut self) -> Vec<PathBuf> {
        self.batch_stream
            .as_mut()
            .map(BatchStream::abort_and_drain)
            .unwrap_or_default()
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
                batch_stream: None,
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
                files.extend(job.take_unclaimed_files());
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
            RunSingle(ScanTicket),
            RecvBatch(Arc<tokio::sync::Mutex<mpsc::Receiver<Result<PathBuf>>>>),
        }

        let action = {
            let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
            let Some(job) = guard.get_mut(&scan_job.job_token) else {
                return Err(RetrieveImageError::JobAlreadyClosed(anyhow!(
                    "Scan job not found"
                )));
            };

            if job.is_batch {
                let rx = if let Some(stream) = &job.batch_stream {
                    Arc::clone(&stream.rx)
                } else {
                    let (tx, rx) = mpsc::channel(BATCH_STREAM_CAPACITY);
                    let rx = Arc::new(tokio::sync::Mutex::new(rx));
                    let job_cancel = CancellationToken::new();
                    let task = tokio::spawn(run_batch_scan_streaming(
                        sane_opts.clone(),
                        scan_service_address.to_string(),
                        job.ticket.clone(),
                        self.busy_retry,
                        tx,
                        job_cancel.clone(),
                    ));
                    job.batch_stream = Some(BatchStream {
                        rx: Arc::clone(&rx),
                        cancel: job_cancel,
                        task,
                    });
                    rx
                };
                Action::RecvBatch(rx)
            } else {
                let removed = guard.remove(&scan_job.job_token).unwrap();
                Action::RunSingle(removed.ticket.clone())
            }
        };

        match action {
            Action::RunSingle(ticket) => {
                let path =
                    run_single_scan(sane_opts, scan_service_address, &ticket, self.busy_retry)
                        .await?;
                Ok(RetrievedImage::File(path))
            }
            Action::RecvBatch(rx) => {
                let item = {
                    let mut rx_guard = rx.lock().await;
                    rx_guard.recv().await
                };

                match item {
                    Some(Ok(path)) => {
                        let still_active = {
                            let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
                            if let Some(job) = guard.get_mut(&scan_job.job_token) {
                                job.expires_at = Instant::now() + JOB_EXPIRATION;
                                true
                            } else {
                                false
                            }
                        };
                        if still_active {
                            Ok(RetrievedImage::File(path))
                        } else {
                            let _ = tokio::fs::remove_file(&path).await;
                            Err(RetrieveImageError::JobAlreadyClosed(anyhow!(
                                "Scan job was cancelled"
                            )))
                        }
                    }
                    Some(Err(err)) => {
                        let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
                        guard.remove(&scan_job.job_token);
                        Err(RetrieveImageError::Other(err))
                    }
                    None => {
                        let mut guard = self.jobs.lock().expect("sane jobs lock poisoned");
                        guard.remove(&scan_job.job_token);
                        Ok(RetrievedImage::NoMoreImages)
                    }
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

fn effective_timeout(sane_opts: &SaneOptions) -> Duration {
    if sane_opts.timeout.is_zero() {
        DEFAULT_SANE_TIMEOUT
    } else {
        sane_opts.timeout
    }
}

fn remaining_until(deadline: tokio::time::Instant, timeout: Duration) -> Result<Duration, ProcessError> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        Err(ProcessError::Timeout {
            name: "Sane".to_string(),
            timeout,
        })
    } else {
        Ok(remaining)
    }
}

enum BatchAttemptOutcome {
    Completed(usize),
    NoDocs(usize),
    DeviceBusy(usize, ProcessError),
    Cancelled,
}

async fn run_single_scan(
    sane_opts: &SaneOptions,
    scan_service_address: &str,
    ticket: &ScanTicket,
    busy_retry: BusyRetryPolicy,
) -> Result<PathBuf> {
    let temp_dir = std::env::temp_dir();
    let program = sane_opts.command.as_deref().unwrap_or("scanimage");
    let timeout = effective_timeout(sane_opts);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut busy_attempt: u32 = 0;

    loop {
        let remaining = remaining_until(deadline, timeout)?;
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
                if deadline.saturating_duration_since(tokio::time::Instant::now()) <= delay {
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

struct BatchScanContext<'a> {
    sane_opts: &'a SaneOptions,
    scan_service_address: &'a str,
    ticket: &'a ScanTicket,
    temp_dir: &'a Path,
    tx: &'a mpsc::Sender<Result<PathBuf>>,
    cancel: &'a CancellationToken,
}

async fn run_batch_attempt_streaming(
    ctx: &BatchScanContext<'_>,
    remaining_count: Option<u32>,
    remaining_time: Duration,
) -> Result<BatchAttemptOutcome> {
    let program = ctx.sane_opts.command.as_deref().unwrap_or("scanimage");
    let batch_dir = ctx
        .temp_dir
        .join(format!("scan-sane-batch-{}", Uuid::new_v4()));
    tokio::fs::create_dir_all(&batch_dir)
        .await
        .with_context(|| format!("Failed to create SANE batch dir {}", batch_dir.display()))?;
    let mut batch_guard = TempDirGuard::new(batch_dir.clone());

    let pattern = batch_dir.join("page-%04d");
    let mut args = build_common_args(ctx.sane_opts, ctx.scan_service_address, ctx.ticket);
    args.push(format!("--batch={}", pattern.to_string_lossy()));
    if let Some(count) = remaining_count {
        args.push(format!("--batch-count={count}"));
    }
    args.extend(ctx.sane_opts.args.iter().cloned());

    let proc_fut = run_process_with_expected_exits(
        program,
        &args,
        &batch_dir,
        "Sane",
        remaining_time,
        &[SANE_EXIT_NO_DOCS, SANE_EXIT_DEVICE_BUSY],
    );
    tokio::pin!(proc_fut);

    let mut poll = tokio::time::interval(BATCH_POLL_INTERVAL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut saw_part_file = false;
    let mut streamed_pages: usize = 0;

    let run_result = loop {
        tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => {
                // Dropping `proc_fut` on return terminates `scanimage` via `KillOnDrop`/`ProcessGroup`,
                // and `batch_guard` cleans up `batch_dir`.
                return Ok(BatchAttemptOutcome::Cancelled);
            }
            res = &mut proc_fut => break res,
            _ = poll.tick() => {
                if !stream_batch_files(
                    &batch_dir,
                    ctx.temp_dir,
                    false,
                    &mut saw_part_file,
                    &mut streamed_pages,
                    ctx.tx,
                ).await? {
                    return Ok(BatchAttemptOutcome::Cancelled);
                }
            }
        }
    };

    let outcome = match run_result {
        Ok(()) => {
            if !stream_batch_files(
                &batch_dir,
                ctx.temp_dir,
                true,
                &mut saw_part_file,
                &mut streamed_pages,
                ctx.tx,
            )
            .await?
            {
                Ok(BatchAttemptOutcome::Cancelled)
            } else {
                Ok(BatchAttemptOutcome::Completed(streamed_pages))
            }
        }
        Err(ProcessError::NonZeroExit {
            code: SANE_EXIT_NO_DOCS,
            ..
        }) => {
            if !stream_batch_files(
                &batch_dir,
                ctx.temp_dir,
                true,
                &mut saw_part_file,
                &mut streamed_pages,
                ctx.tx,
            )
            .await?
            {
                Ok(BatchAttemptOutcome::Cancelled)
            } else {
                Ok(BatchAttemptOutcome::NoDocs(streamed_pages))
            }
        }
        Err(
            err @ ProcessError::NonZeroExit {
                code: SANE_EXIT_DEVICE_BUSY,
                ..
            },
        ) => {
            if !stream_batch_files(
                &batch_dir,
                ctx.temp_dir,
                true,
                &mut saw_part_file,
                &mut streamed_pages,
                ctx.tx,
            )
            .await?
            {
                Ok(BatchAttemptOutcome::Cancelled)
            } else {
                Ok(BatchAttemptOutcome::DeviceBusy(streamed_pages, err))
            }
        }
        Err(err) => Err(err.into()),
    };

    let _ = tokio::fs::remove_dir_all(&batch_dir).await;
    batch_guard.disarm();
    outcome
}

async fn run_batch_scan_streaming(
    sane_opts: SaneOptions,
    scan_service_address: String,
    ticket: ScanTicket,
    busy_retry: BusyRetryPolicy,
    tx: mpsc::Sender<Result<PathBuf>>,
    cancel: CancellationToken,
) {
    let temp_dir = std::env::temp_dir();
    let ctx = BatchScanContext {
        sane_opts: &sane_opts,
        scan_service_address: &scan_service_address,
        ticket: &ticket,
        temp_dir: &temp_dir,
        tx: &tx,
        cancel: &cancel,
    };
    if let Err(err) = run_batch_scan_loop(&ctx, busy_retry).await {
        let _ = tx.send(Err(err)).await;
    }
}

async fn run_batch_scan_loop(ctx: &BatchScanContext<'_>, busy_retry: BusyRetryPolicy) -> Result<()> {
    let timeout = effective_timeout(ctx.sane_opts);
    let deadline = tokio::time::Instant::now() + timeout;

    let mut total_pages: usize = 0;
    let mut consecutive_busy_without_progress: u32 = 0;

    loop {
        if ctx.cancel.is_cancelled() {
            return Ok(());
        }

        let remaining_count = if ctx.ticket.images_to_transfer > 0 {
            let rem = ctx
                .ticket
                .images_to_transfer
                .saturating_sub(total_pages as u32);
            if rem == 0 {
                break;
            }
            Some(rem)
        } else {
            None
        };

        let remaining_time = match remaining_until(deadline, timeout) {
            Ok(rem) => rem,
            Err(_) if total_pages > 0 => {
                warn!(
                    collected = total_pages,
                    "SANE batch scan reached timeout after streaming partial pages; finishing batch"
                );
                break;
            }
            Err(err) => return Err(err.into()),
        };

        match run_batch_attempt_streaming(ctx, remaining_count, remaining_time).await? {
            BatchAttemptOutcome::Cancelled => return Ok(()),
            BatchAttemptOutcome::Completed(pages) => {
                total_pages += pages;
                break;
            }
            BatchAttemptOutcome::NoDocs(pages) => {
                total_pages += pages;
                debug!("SANE batch scan ended with SANE_STATUS_NO_DOCS (exit code 7)");
                break;
            }
            BatchAttemptOutcome::DeviceBusy(new_pages, err) => {
                total_pages += new_pages;

                if ctx.ticket.images_to_transfer > 0
                    && total_pages >= ctx.ticket.images_to_transfer as usize
                {
                    break;
                }

                let delay = if new_pages > 0 {
                    consecutive_busy_without_progress = 0;
                    busy_retry.delay_for(0)
                } else {
                    if consecutive_busy_without_progress >= busy_retry.max_consecutive_retries {
                        if total_pages > 0 {
                            warn!(
                                collected = total_pages,
                                retries = consecutive_busy_without_progress,
                                "SANE remained busy (exit code 3) with no additional pages; finishing with already-scanned pages"
                            );
                            break;
                        }
                        return Err(err.into());
                    }
                    consecutive_busy_without_progress += 1;
                    busy_retry.delay_for(consecutive_busy_without_progress)
                };

                if deadline.saturating_duration_since(tokio::time::Instant::now()) <= delay {
                    if total_pages > 0 {
                        warn!(
                            collected = total_pages,
                            "SANE batch scan timeout reached before Device busy retry; finishing with already-scanned pages"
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
                    total_pages,
                    consecutive_busy = consecutive_busy_without_progress,
                    delay_ms = delay.as_millis() as u64,
                    "SANE batch scan interrupted by SANE_STATUS_DEVICE_BUSY (exit code 3); resuming after settle delay"
                );
                tokio::select! {
                    _ = ctx.cancel.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(delay) => {}
                }
            }
        }
    }

    debug!(count = total_pages, "Streamed SANE batch pages");
    Ok(())
}

/// Detaches ready pages from `batch_dir` into standalone temp files and sends them into `tx`.
/// Returns `Ok(false)` if the receiver was closed/dropped.
async fn stream_batch_files(
    batch_dir: &Path,
    temp_dir: &Path,
    process_exited: bool,
    saw_part_file: &mut bool,
    sent_count: &mut usize,
    tx: &mpsc::Sender<Result<PathBuf>>,
) -> Result<bool> {
    let mut entries = Vec::new();
    let mut dir = tokio::fs::read_dir(batch_dir)
        .await
        .with_context(|| format!("Failed to read SANE batch dir {}", batch_dir.display()))?;
    while let Some(entry) = dir.next_entry().await.unwrap_or(None) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("part") {
            *saw_part_file = true;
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

    // When `process_exited` is false, only detach pages guaranteed to be completely written:
    // - If `scanimage` uses `.part` files (modern SANE), every non-`.part` file was atomically renamed on EOF.
    // - Otherwise, hold back the latest file until another page appears or `scanimage` exits.
    let ready_count = if process_exited || *saw_part_file {
        entries.len()
    } else {
        entries.len().saturating_sub(1)
    };

    for src in entries.into_iter().take(ready_count) {
        let dst = temp_dir.join(format!("scan-sane-image-{}", Uuid::new_v4()));
        tokio::fs::rename(&src, &dst).await.with_context(|| {
            format!(
                "Failed to detach SANE batch page {} to {}",
                src.display(),
                dst.display()
            )
        })?;
        let guard = TempFileGuard::new(dst);
        let Ok(permit) = tx.reserve().await else {
            return Ok(false);
        };
        permit.send(Ok(guard.into_path()));
        *sent_count += 1;
    }

    Ok(true)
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

    #[tokio::test]
    async fn sane_scanner_adf_batch_streams_page1_before_page2_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let fake_scanimage = dir.path().join("fake-streaming.sh");
        let release_file = dir.path().join("release-page2");
        // Emulates modern scanimage: writes page-0001.part -> renames to page-0001 -> starts
        // page-0002.part and blocks until `release_file` appears.
        let script = format!(
            "#!/bin/sh\n\
             printf 'streamed-page1' > page-0001.part\n\
             mv page-0001.part page-0001\n\
             printf 'in-progress' > page-0002.part\n\
             while [ ! -f {rel} ]; do sleep 0.05; done\n\
             printf 'streamed-page2' > page-0002.part\n\
             mv page-0002.part page-0002\n\
             exit 7\n",
            rel = release_file.to_string_lossy(),
        );
        write_executable_script(&fake_scanimage, &script);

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

        // Page 1 must arrive while page 2 is still blocked waiting for `release_file`.
        let RetrievedImage::File(p1) = tokio::time::timeout(
            Duration::from_secs(3),
            scanner.retrieve_image("http://192.168.8.20:80/wsd/scan", &job),
        )
        .await
        .expect("page 1 should stream before scanimage exits")
        .unwrap()
        else {
            panic!("expected streamed page 1");
        };
        assert_eq!(std::fs::read(&p1).unwrap(), b"streamed-page1");
        let _ = std::fs::remove_file(&p1);

        // Now unblock page 2 and verify it arrives cleanly followed by NoMoreImages.
        std::fs::write(&release_file, "go").unwrap();
        let RetrievedImage::File(p2) = tokio::time::timeout(
            Duration::from_secs(3),
            scanner.retrieve_image("http://192.168.8.20:80/wsd/scan", &job),
        )
        .await
        .expect("page 2 should arrive once released")
        .unwrap()
        else {
            panic!("expected streamed page 2");
        };
        assert_eq!(std::fs::read(&p2).unwrap(), b"streamed-page2");
        let _ = std::fs::remove_file(&p2);

        assert_eq!(
            scanner
                .retrieve_image("http://192.168.8.20:80/wsd/scan", &job)
                .await
                .unwrap(),
            RetrievedImage::NoMoreImages
        );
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
