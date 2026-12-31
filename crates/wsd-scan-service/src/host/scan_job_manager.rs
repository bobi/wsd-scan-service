use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;
use chrono::Local;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

const MAX_CONCURRENT_JOB_STARTS: usize = 16;
const POST_PROCESSOR_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_CANCEL_JOB_TIMEOUT: Duration = Duration::from_secs(2);

use crate::backend::{DirectScanJobStarter, ScanExecutor};
use crate::config::{AppConfig, ScanBackend};
use crate::host::file_utils::{TempFileGuard, move_to_unique_file};
use crate::host::repository::DeviceRepository;
use wsd_scan::{
    InputSource, RetrieveImageError, RetrievedImage, ScanJob, ScanJobStarter, ScanTicket,
    SubscriptionEventType, format_to_extension, snap_resolution,
};

pub struct QueuedScanJob {
    scan_service_address: String,
    scan_job: ScanJob,
    is_adf: bool,
    backend: Arc<dyn ScanExecutor>,
    completion_tx: Option<oneshot::Sender<()>>,
}

struct PostProcessItem {
    job_id: u32,
    page_num: u32,
    raw_path: PathBuf,
    converter_name: Option<String>,
    default_ext: String,
    base_name: String,
    backend: Arc<dyn ScanExecutor>,
}

pub struct ScanJobManager {
    config: Arc<AppConfig>,
    repository: Arc<DeviceRepository>,
    wsd_scanner: Option<Arc<dyn ScanExecutor>>,
    sane_scanner: Option<Arc<dyn ScanExecutor>>,
    tx: mpsc::Sender<QueuedScanJob>,
    start_permits: Arc<Semaphore>,
    cancel: CancellationToken,
}

impl ScanJobManager {
    pub fn new(
        config: Arc<AppConfig>,
        repository: Arc<DeviceRepository>,
        scanner: Arc<dyn ScanExecutor>,
        cancel: CancellationToken,
    ) -> (Arc<Self>, mpsc::Receiver<QueuedScanJob>) {
        Self::new_with_backends(config, repository, Some(scanner), None, cancel)
    }

    pub fn new_with_backends(
        config: Arc<AppConfig>,
        repository: Arc<DeviceRepository>,
        wsd_scanner: Option<Arc<dyn ScanExecutor>>,
        sane_scanner: Option<Arc<dyn ScanExecutor>>,
        cancel: CancellationToken,
    ) -> (Arc<Self>, mpsc::Receiver<QueuedScanJob>) {
        let (tx, rx) = mpsc::channel(64);
        let manager = Arc::new(Self {
            config,
            repository,
            wsd_scanner,
            sane_scanner,
            tx,
            start_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_JOB_STARTS)),
            cancel,
        });
        (manager, rx)
    }

    pub async fn run_processor(self: Arc<Self>, mut rx: mpsc::Receiver<QueuedScanJob>) {
        debug!("Starting scan job processor loop");
        let (post_tx, post_rx) = mpsc::channel::<PostProcessItem>(128);
        let post_worker = tokio::spawn(run_post_processor(
            post_rx,
            PathBuf::from(&self.config.output_dir),
        ));

        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                maybe_job = rx.recv() => {
                    let Some(job) = maybe_job else {
                        break;
                    };
                    self.process_job(job, &post_tx).await;
                }
            }
        }

        // Close channel and let any already-retrieved pages finish converting and saving,
        // bounded by POST_PROCESSOR_DRAIN_TIMEOUT so a wedged converter cannot hang shutdown.
        drop(post_tx);
        match tokio::time::timeout(POST_PROCESSOR_DRAIN_TIMEOUT, post_worker).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!(error = %err, "Image post-processor task panicked"),
            Err(_) => warn!(
                timeout = ?POST_PROCESSOR_DRAIN_TIMEOUT,
                "Timed out waiting for image post-processor to drain on shutdown"
            ),
        }
        debug!("Scan job processor loop completed");
    }

    async fn process_job(&self, mut queued: QueuedScanJob, post_tx: &mpsc::Sender<PostProcessItem>) {
        let job_id = queued.scan_job.job_id;
        info!(job_id, "Processing scan job");

        match self.retrieve_images(&queued, post_tx).await {
            Ok(count) => info!(job_id, count, "Successfully retrieved images for job"),
            Err(err) => {
                error!(job_id, error = %err, "Failed to retrieve image for job");
                if err.should_cancel_job() {
                    let cancel_fut = queued
                        .backend
                        .cancel_scan_job(&queued.scan_service_address, &queued.scan_job);
                    let cancel_res = if self.cancel.is_cancelled() {
                        match tokio::time::timeout(SHUTDOWN_CANCEL_JOB_TIMEOUT, cancel_fut).await {
                            Ok(res) => res,
                            Err(_) => {
                                warn!(job_id, "Timed out cancelling scan job during shutdown");
                                Ok(())
                            }
                        }
                    } else {
                        cancel_fut.await
                    };
                    if let Err(cancel_err) = cancel_res {
                        warn!(job_id, error = %cancel_err, "Failed to cancel job");
                    }
                }
            }
        }

        if let Some(done_tx) = queued.completion_tx.take() {
            let _ = done_tx.send(());
        }
    }

    async fn retrieve_images(
        &self,
        queued: &QueuedScanJob,
        post_tx: &mpsc::Sender<PostProcessItem>,
    ) -> std::result::Result<u32, RetrieveImageError> {
        let target_count = queued.scan_job.images_to_transfer;
        let is_multipage = queued.is_adf || target_count > 1;
        let job_timestamp = Local::now().format("%Y-%m-%d_%H%M%S").to_string();
        let mut retrieved: u32 = 0;

        while target_count == 0 || retrieved < target_count {
            if self.cancel.is_cancelled() {
                return Err(RetrieveImageError::Other(anyhow!("Service shutting down")));
            }

            let next_image = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    return Err(RetrieveImageError::Other(anyhow!("Service shutting down")));
                }
                res = queued
                    .backend
                    .retrieve_image(&queued.scan_service_address, &queued.scan_job) => res?,
            };

            let image_path = match next_image {
                RetrievedImage::File(path) => path,
                RetrievedImage::NoMoreImages => {
                    debug!(
                        job_id = queued.scan_job.job_id,
                        retrieved,
                        "Scanner reported no more images available; finished retrieving images"
                    );
                    break;
                }
            };

            let image_guard = TempFileGuard::new(image_path);
            let is_empty = tokio::fs::metadata(image_guard.path())
                .await
                .map(|m| m.len() == 0)
                .unwrap_or(true);
            if is_empty {
                return Err(RetrieveImageError::Other(anyhow!(
                    "Scanner returned no image data after {retrieved} transferred image(s)"
                )));
            }

            retrieved += 1;
            let default_ext = queued
                .scan_job
                .document_format
                .as_deref()
                .map(format_to_extension)
                .unwrap_or("jpg")
                .to_string();
            let base_name = if is_multipage {
                format!("{job_timestamp}_{retrieved:03}")
            } else {
                job_timestamp.clone()
            };
            let item = PostProcessItem {
                job_id: queued.scan_job.job_id,
                page_num: retrieved,
                raw_path: image_guard.into_path(),
                converter_name: queued.scan_job.image_converter.clone(),
                default_ext,
                base_name,
                backend: Arc::clone(&queued.backend),
            };

            if let Err(send_err) = post_tx.send(item).await {
                let _ = tokio::fs::remove_file(&send_err.0.raw_path).await;
                return Err(RetrieveImageError::Other(anyhow!(
                    "Image post-processor channel closed"
                )));
            }
        }

        Ok(retrieved)
    }
}

async fn run_post_processor(
    mut rx: mpsc::Receiver<PostProcessItem>,
    output_dir: PathBuf,
) {
    debug!("Starting image post-processor loop");
    while let Some(item) = rx.recv().await {
        let raw_backup = item.raw_path.clone();
        let converted_path = match item
            .backend
            .convert_image(item.raw_path, item.converter_name.as_deref())
            .await
        {
            Ok(path) => path,
            Err(err) => {
                let _ = tokio::fs::remove_file(&raw_backup).await;
                error!(
                    job_id = item.job_id,
                    page = item.page_num,
                    error = %err,
                    "Failed to convert scanned image"
                );
                continue;
            }
        };

        let converted_guard = TempFileGuard::new(converted_path);
        let is_empty = tokio::fs::metadata(converted_guard.path())
            .await
            .map(|m| m.len() == 0)
            .unwrap_or(true);
        if is_empty {
            error!(
                job_id = item.job_id,
                page = item.page_num,
                "Converted image file is empty"
            );
            continue;
        }

        let ext = converted_guard
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .filter(|e| !e.is_empty())
            .unwrap_or(item.default_ext.as_str());
        let target = output_dir.join(format!("{}.{ext}", item.base_name));
        let src = converted_guard.path().to_path_buf();

        let move_res = tokio::task::spawn_blocking(move || move_to_unique_file(&src, &target)).await;
        match move_res {
            Ok(Ok(saved_path)) => {
                let _ = converted_guard.into_path();
                info!(
                    job_id = item.job_id,
                    page = item.page_num,
                    path = %saved_path.display(),
                    "Saved scanned image"
                );
            }
            Ok(Err(err)) => {
                error!(
                    job_id = item.job_id,
                    page = item.page_num,
                    error = %err,
                    "Failed to save scanned image"
                );
            }
            Err(join_err) => {
                error!(
                    job_id = item.job_id,
                    page = item.page_num,
                    error = %join_err,
                    "Blocking file save task failed"
                );
            }
        }
    }
    debug!("Image post-processor loop completed");
}

impl ScanJobStarter for ScanJobManager {
    fn start_new_job(
        &self,
        device_address: Option<String>,
        client_subscription_id: Option<String>,
        client_context: String,
        scan_identifier: String,
        input_source: Option<String>,
    ) {
        let device = client_subscription_id
            .as_deref()
            .and_then(|cid| self.repository.get_by_client_subscription_id(cid))
            .or_else(|| {
                device_address
                    .as_deref()
                    .and_then(|addr| self.repository.get_by_host_address(addr))
            });

        let Some(device) = device else {
            warn!(
                ?device_address,
                ?client_subscription_id,
                "Device not found for ScanAvailableEvent"
            );
            return;
        };

        let Some(dest_token) = device
            .subscriptions
            .get(&SubscriptionEventType::ScanAvailableEvent)
            .and_then(|s| s.destination_tokens.get(&client_context))
            .cloned()
        else {
            warn!(
                device_id = %device.device_id,
                %client_context,
                "Destination token not found for client context"
            );
            return;
        };

        let profile_backend = self.config.profile_backend_by_id(&client_context);
        let mut ticket = device
            .scan_tickets
            .get(&client_context)
            .cloned()
            .unwrap_or_default();
        if let Some(src) = input_source {
            ticket.input_source = Some(InputSource::parse(&src));
            if profile_backend == ScanBackend::Wsd
                && let Some(cfg) = &device.scanner_config
            {
                let supported = cfg.resolutions_for_source(ticket.input_source.as_ref());
                ticket.resolution = snap_resolution(ticket.resolution, supported);
            }
        }
        let is_adf = ticket.input_source.as_ref().is_some_and(InputSource::is_adf);
        if is_adf {
            ticket.images_to_transfer = 0;
        }

        let Ok(permit) = Arc::clone(&self.start_permits).try_acquire_owned() else {
            warn!(
                device_id = %device.device_id,
                "Too many concurrent scan job start requests; dropping callback"
            );
            return;
        };

        let selected_scanner = match profile_backend {
            ScanBackend::Sane => self.sane_scanner.as_ref().or(self.wsd_scanner.as_ref()),
            ScanBackend::Wsd => self.wsd_scanner.as_ref(),
        };
        let Some(scanner) = selected_scanner.cloned() else {
            error!(
                device_id = %device.device_id,
                backend = ?profile_backend,
                "No scan executor configured for profile backend"
            );
            return;
        };
        let tx = self.tx.clone();
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                _ = cancel.cancelled() => (),
                res = scanner.create_scan_job(&device.scan_service_address, &scan_identifier, &dest_token, &ticket) => {
                    match res {
                        Ok(scan_job) => {
                            let job_id = scan_job.job_id;
                            let dev_id = device.device_id.clone();
                            let queued = QueuedScanJob {
                                scan_service_address: device.scan_service_address,
                                scan_job,
                                is_adf,
                                backend: scanner,
                                completion_tx: None,
                            };
                            if tx.send(queued).await.is_ok() {
                                info!(job_id, device_id = %dev_id, backend = ?profile_backend, "Added new scan job to process");
                            }
                        }
                        Err(err) => {
                            error!(device_id = %device.device_id, backend = ?profile_backend, error = %err, "Failed to create scan job");
                        }
                    }
                }
            }
        });
    }
}

impl DirectScanJobStarter for ScanJobManager {
    fn start_direct_job(
        &self,
        device_id: String,
        device_address: String,
        mut ticket: ScanTicket,
        backend: Arc<dyn ScanExecutor>,
    ) -> oneshot::Receiver<()> {
        let is_adf = ticket.input_source.as_ref().is_some_and(InputSource::is_adf);
        if is_adf {
            ticket.images_to_transfer = 0;
        }

        let (done_tx, done_rx) = oneshot::channel();
        let Ok(permit) = Arc::clone(&self.start_permits).try_acquire_owned() else {
            warn!(
                %device_id,
                "Too many concurrent scan job start requests; dropping direct job"
            );
            return done_rx;
        };

        let tx = self.tx.clone();
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                _ = cancel.cancelled() => (),
                res = backend.create_scan_job(&device_address, "", "", &ticket) => {
                    match res {
                        Ok(scan_job) => {
                            let job_id = scan_job.job_id;
                            let queued = QueuedScanJob {
                                scan_service_address: device_address,
                                scan_job,
                                is_adf,
                                backend,
                                completion_tx: Some(done_tx),
                            };
                            if tx.send(queued).await.is_ok() {
                                info!(job_id, %device_id, "Added new direct scan job to process");
                            }
                        }
                        Err(err) => {
                            error!(%device_id, error = %err, "Failed to create direct scan job");
                        }
                    }
                }
            }
        });

        done_rx
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use chrono::{Duration as ChronoDuration, Utc};
    use tempfile::tempdir;

    use super::*;
    use crate::host::test_support::{FakeRetrieveFault, FakeScanner, sample_config, sample_device};
    use wsd_scan::{ScanTicket, Subscription};

    #[tokio::test]
    async fn retrieves_multi_page_and_cancels_on_empty_image() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path().to_string_lossy().into_owned());
        let repo = Arc::new(DeviceRepository::new());
        let fake = Arc::new(FakeScanner::new());
        fake.images_per_job.store(2, Ordering::Relaxed);

        let mut dev = sample_device("dev-1", "http://192.168.1.50:80/mex");
        let mut tokens = HashMap::new();
        tokens.insert("profile-1".to_string(), "dest-tok-1".to_string());
        dev.subscriptions.insert(
            SubscriptionEventType::ScanAvailableEvent,
            Subscription {
                identifier: "sub-1".to_string(),
                client_identifier: "client-sub-1".to_string(),
                manager_address: "http://192.168.1.50:80/wsd/scan".to_string(),
                reference_headers_xml: String::new(),
                expires: Utc::now() + ChronoDuration::minutes(5),
                destination_tokens: tokens,
            },
        );
        dev.scan_tickets
            .insert("profile-1".to_string(), ScanTicket::default());
        repo.add(dev);

        let cancel = CancellationToken::new();
        let (manager, rx) =
            ScanJobManager::new(Arc::new(cfg), Arc::clone(&repo), fake.clone(), cancel.clone());
        let proc_task = tokio::spawn(Arc::clone(&manager).run_processor(rx));

        manager.start_new_job(
            Some("192.168.1.50".to_string()),
            Some("client-sub-1".to_string()),
            "profile-1".to_string(),
            "scan-1".to_string(),
            Some("Platen".to_string()),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let count = std::fs::read_dir(dir.path()).unwrap().count();
            if count == 2 || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let files: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files.len(), 2);
        assert!(files.iter().any(|f| f.ends_with(".jpg")));
        assert!(files.iter().any(|f| f.ends_with(".png")));
        assert!(fake.cancelled.lock().unwrap().is_empty());

        fake.images_per_job.store(1, Ordering::Relaxed);
        fake.return_empty_file.store(true, Ordering::Relaxed);
        manager.start_new_job(
            Some("192.168.1.50".to_string()),
            None,
            "profile-1".to_string(),
            "scan-2".to_string(),
            None,
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while fake.cancelled.lock().unwrap().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(*fake.cancelled.lock().unwrap(), vec![42]);

        cancel.cancel();
        let _ = proc_task.await;
    }

    #[tokio::test]
    async fn adf_zero_images_to_transfer_stops_cleanly_on_no_images_available_and_skips_cancel_on_cancelled() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path().to_string_lossy().into_owned());
        let repo = Arc::new(DeviceRepository::new());
        let fake = Arc::new(FakeScanner::new());
        fake.images_per_job.store(0, Ordering::Relaxed);
        *fake.fault_after_images.lock().unwrap() = Some((2, FakeRetrieveFault::NoMoreImages));

        let mut dev = sample_device("dev-1", "http://192.168.1.50:80/mex");
        let mut tokens = HashMap::new();
        tokens.insert("profile-1".to_string(), "dest-tok-1".to_string());
        dev.subscriptions.insert(
            SubscriptionEventType::ScanAvailableEvent,
            Subscription {
                identifier: "sub-1".to_string(),
                client_identifier: "client-sub-1".to_string(),
                manager_address: "http://192.168.1.50:80/wsd/scan".to_string(),
                reference_headers_xml: String::new(),
                expires: Utc::now() + ChronoDuration::minutes(5),
                destination_tokens: tokens,
            },
        );
        dev.scan_tickets
            .insert("profile-1".to_string(), ScanTicket::default());
        repo.add(dev);

        let cancel = CancellationToken::new();
        let (manager, rx) =
            ScanJobManager::new(Arc::new(cfg), Arc::clone(&repo), fake.clone(), cancel.clone());
        let proc_task = tokio::spawn(Arc::clone(&manager).run_processor(rx));

        // Match device strictly via client_subscription_id even when peer IP differs (e.g. NAT/dual-stack)
        manager.start_new_job(
            Some("10.99.99.99".to_string()),
            Some("client-sub-1".to_string()),
            "profile-1".to_string(),
            "scan-adf".to_string(),
            Some("ADF".to_string()),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while fake.retrieve_counter.load(Ordering::Relaxed) < 3
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut adf_files: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        adf_files.sort();
        assert_eq!(adf_files.len(), 2);
        assert!(adf_files[0].ends_with("_001.jpg"), "got {:?}", adf_files);
        assert!(adf_files[1].ends_with("_002.png"), "got {:?}", adf_files);
        assert_eq!(fake.created_tickets.lock().unwrap()[0].images_to_transfer, 0);
        assert!(fake.cancelled.lock().unwrap().is_empty());

        // ClientErrorJobCancelled must NOT trigger CancelJob
        fake.retrieve_counter.store(0, Ordering::Relaxed);
        *fake.fault_after_images.lock().unwrap() = Some((0, FakeRetrieveFault::JobAlreadyClosed));
        manager.start_new_job(
            Some("192.168.1.50".to_string()),
            Some("client-sub-1".to_string()),
            "profile-1".to_string(),
            "scan-cancelled".to_string(),
            Some("ADFDuplex".to_string()),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while fake.retrieve_counter.load(Ordering::Relaxed) < 1
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert_eq!(fake.created_tickets.lock().unwrap()[1].images_to_transfer, 0);
        assert!(fake.cancelled.lock().unwrap().is_empty());

        cancel.cancel();
        let _ = proc_task.await;
    }

    #[tokio::test]
    async fn retrieval_does_not_block_on_conversion_and_shutdown_drains_pending_pages() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path().to_string_lossy().into_owned());
        let repo = Arc::new(DeviceRepository::new());
        let fake = Arc::new(FakeScanner::new());
        fake.images_per_job.store(2, Ordering::Relaxed);
        fake.convert_delay_ms.store(200, Ordering::Relaxed);

        let mut dev = sample_device("dev-1", "http://192.168.1.50:80/mex");
        let mut tokens = HashMap::new();
        tokens.insert("profile-1".to_string(), "dest-tok-1".to_string());
        dev.subscriptions.insert(
            SubscriptionEventType::ScanAvailableEvent,
            Subscription {
                identifier: "sub-1".to_string(),
                client_identifier: "client-sub-1".to_string(),
                manager_address: "http://192.168.1.50:80/wsd/scan".to_string(),
                reference_headers_xml: String::new(),
                expires: Utc::now() + ChronoDuration::minutes(5),
                destination_tokens: tokens,
            },
        );
        dev.scan_tickets
            .insert("profile-1".to_string(), ScanTicket::default());
        repo.add(dev);

        let cancel = CancellationToken::new();
        let (manager, rx) =
            ScanJobManager::new(Arc::new(cfg), Arc::clone(&repo), fake.clone(), cancel.clone());
        let proc_task = tokio::spawn(Arc::clone(&manager).run_processor(rx));

        manager.start_new_job(
            Some("192.168.1.50".to_string()),
            Some("client-sub-1".to_string()),
            "profile-1".to_string(),
            "scan-pipelined".to_string(),
            Some("Platen".to_string()),
        );

        // Both pages must be retrieved long before the first 200ms conversion finishes.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while fake.retrieve_counter.load(Ordering::Relaxed) < 2
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(fake.retrieve_counter.load(Ordering::Relaxed), 2);
        assert_eq!(fake.convert_counter.load(Ordering::Relaxed), 0);

        // Shutdown immediately: already-retrieved pages must still finish converting and saving.
        cancel.cancel();
        proc_task.await.unwrap();

        assert_eq!(fake.convert_counter.load(Ordering::Relaxed), 2);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn routes_jobs_to_per_profile_backend_override() {
        let dir = tempdir().unwrap();
        let mut cfg = sample_config(dir.path().to_string_lossy().into_owned());
        cfg.backend = ScanBackend::Sane;
        cfg.profiles.push(crate::config::ScanProfile {
            id: "profile-adf-wsd".to_string(),
            name: "ADF via WSD".to_string(),
            resolution: 300,
            source: Some("ADF".to_string()),
            mode: None,
            format: None,
            converter: None,
            backend: Some(ScanBackend::Wsd),
        });

        let repo = Arc::new(DeviceRepository::new());
        let wsd_fake = Arc::new(FakeScanner::new());
        let sane_fake = Arc::new(FakeScanner::new());
        // Simulate WSD/SANE returning ImagesToTransfer=0 for a non-ADF single-page scan
        sane_fake.images_per_job.store(0, Ordering::Relaxed);
        *sane_fake.fault_after_images.lock().unwrap() = Some((1, FakeRetrieveFault::NoMoreImages));

        let mut dev = sample_device("dev-1", "http://192.168.1.50:80/mex");
        let mut tokens = HashMap::new();
        tokens.insert("profile-1".to_string(), "tok-1".to_string());
        tokens.insert("profile-adf-wsd".to_string(), "tok-2".to_string());
        dev.subscriptions.insert(
            SubscriptionEventType::ScanAvailableEvent,
            Subscription {
                identifier: "sub-1".to_string(),
                client_identifier: "client-sub-1".to_string(),
                manager_address: "http://192.168.1.50:80/wsd/scan".to_string(),
                reference_headers_xml: String::new(),
                expires: Utc::now() + ChronoDuration::minutes(5),
                destination_tokens: tokens,
            },
        );
        dev.scan_tickets
            .insert("profile-1".to_string(), ScanTicket::default());
        dev.scan_tickets.insert(
            "profile-adf-wsd".to_string(),
            ScanTicket {
                input_source: Some(InputSource::Adf),
                ..ScanTicket::default()
            },
        );
        repo.add(dev);

        let cancel = CancellationToken::new();
        let (manager, rx) = ScanJobManager::new_with_backends(
            Arc::new(cfg),
            Arc::clone(&repo),
            Some(wsd_fake.clone()),
            Some(sane_fake.clone()),
            cancel.clone(),
        );
        let proc_task = tokio::spawn(Arc::clone(&manager).run_processor(rx));

        // profile-1 inherits global backend = Sane
        manager.start_new_job(
            Some("192.168.1.50".to_string()),
            Some("client-sub-1".to_string()),
            "profile-1".to_string(),
            "scan-sane".to_string(),
            None,
        );
        // profile-adf-wsd overrides backend = Wsd
        manager.start_new_job(
            Some("192.168.1.50".to_string()),
            Some("client-sub-1".to_string()),
            "profile-adf-wsd".to_string(),
            "scan-wsd".to_string(),
            Some("ADF".to_string()),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while (sane_fake.retrieve_counter.load(Ordering::Relaxed) < 1
            || wsd_fake.retrieve_counter.load(Ordering::Relaxed) < 1)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert_eq!(sane_fake.created_tickets.lock().unwrap().len(), 1);
        assert_eq!(wsd_fake.created_tickets.lock().unwrap().len(), 1);
        assert_eq!(wsd_fake.created_tickets.lock().unwrap()[0].images_to_transfer, 0);

        cancel.cancel();
        let _ = proc_task.await;

        let files: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files.len(), 2, "got {files:?}");
        // Non-ADF job with images_to_transfer=0 must NOT get _001; ADF job MUST get _001
        assert!(
            files.iter().any(|f| !f.contains("_001") && f.ends_with(".jpg")),
            "expected non-ADF file without _001, got {files:?}"
        );
        assert!(
            files.iter().any(|f| f.ends_with("_001.jpg")),
            "expected ADF file with _001, got {files:?}"
        );
    }

    #[tokio::test]
    async fn shutdown_interrupts_inflight_retrieve_image_promptly() {
        struct HangingRetrieveExecutor {
            started: Arc<tokio::sync::Notify>,
            cancelled: Arc<std::sync::atomic::AtomicBool>,
        }

        #[async_trait::async_trait]
        impl ScanExecutor for HangingRetrieveExecutor {
            async fn create_scan_job(
                &self,
                _scan_service_address: &str,
                _scan_identifier: &str,
                _destination_token: &str,
                _scan_ticket: &ScanTicket,
            ) -> anyhow::Result<ScanJob> {
                Ok(ScanJob {
                    job_id: 99,
                    job_token: "tok".to_string(),
                    images_to_transfer: 1,
                    document_format: Some("jfif".to_string()),
                    image_converter: None,
                })
            }

            async fn cancel_scan_job(
                &self,
                _scan_service_address: &str,
                _scan_job: &ScanJob,
            ) -> anyhow::Result<()> {
                self.cancelled.store(true, Ordering::SeqCst);
                Ok(())
            }

            async fn retrieve_image(
                &self,
                _scan_service_address: &str,
                _scan_job: &ScanJob,
            ) -> std::result::Result<RetrievedImage, RetrieveImageError> {
                self.started.notify_one();
                std::future::pending().await
            }
        }

        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path().to_string_lossy().into_owned());
        let repo = Arc::new(DeviceRepository::new());
        let started = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hanging = Arc::new(HangingRetrieveExecutor {
            started: Arc::clone(&started),
            cancelled: Arc::clone(&cancelled),
        });

        let cancel = CancellationToken::new();
        let (manager, rx) = ScanJobManager::new(
            Arc::new(cfg),
            Arc::clone(&repo),
            hanging.clone(),
            cancel.clone(),
        );
        let proc_task = tokio::spawn(Arc::clone(&manager).run_processor(rx));

        let _done = manager.start_direct_job(
            "dev-hang".to_string(),
            "192.168.1.50".to_string(),
            ScanTicket::default(),
            hanging,
        );

        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("retrieve_image should have started");

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), proc_task)
            .await
            .expect("processor should exit promptly when cancelled during retrieve_image")
            .unwrap();
        assert!(cancelled.load(Ordering::SeqCst));
    }
}
