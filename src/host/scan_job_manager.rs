use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Result, bail};
use chrono::Local;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::config::AppConfig;
use crate::host::file_utils::move_to_unique_file;
use crate::host::repository::DeviceRepository;
use crate::models::{
    DirectScanJobStarter, ScanJob, ScanJobStarter, ScanTicket, ScannerBackend,
    SubscriptionEventType, format_to_extension, is_adf_source, snap_resolution,
};
use crate::soap::SoapFaultError;
use crate::wsd::scan;

pub struct QueuedScanJob {
    scan_service_address: String,
    scan_job: ScanJob,
    backend: Arc<dyn ScannerBackend>,
    completion_tx: Option<oneshot::Sender<()>>,
}

struct PostProcessItem {
    job_id: u32,
    page_num: u32,
    raw_path: PathBuf,
    converter_name: Option<String>,
    default_ext: String,
    timestamp: String,
    backend: Arc<dyn ScannerBackend>,
}

pub struct ScanJobManager {
    config: AppConfig,
    repository: Arc<DeviceRepository>,
    scanner: Arc<dyn ScannerBackend>,
    tx: mpsc::Sender<QueuedScanJob>,
    cancel: CancellationToken,
}

impl ScanJobManager {
    pub fn new(
        config: AppConfig,
        repository: Arc<DeviceRepository>,
        scanner: Arc<dyn ScannerBackend>,
        cancel: CancellationToken,
    ) -> (Arc<Self>, mpsc::Receiver<QueuedScanJob>) {
        let (tx, rx) = mpsc::channel(64);
        let manager = Arc::new(Self {
            config,
            repository,
            scanner,
            tx,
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

        // Close channel and let any already-retrieved pages finish converting and saving.
        drop(post_tx);
        if let Err(err) = post_worker.await {
            warn!(error = %err, "Image post-processor task panicked");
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
                if should_cancel_on_error(&err)
                    && let Err(cancel_err) = queued
                        .backend
                        .cancel_scan_job(&queued.scan_service_address, &queued.scan_job)
                        .await
                {
                    warn!(job_id, error = %cancel_err, "Failed to cancel job");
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
    ) -> Result<u32> {
        let target_count = queued.scan_job.images_to_transfer;
        let mut retrieved: u32 = 0;

        while target_count == 0 || retrieved < target_count {
            if self.cancel.is_cancelled() {
                bail!("Service shutting down");
            }

            let image_path = match queued
                .backend
                .retrieve_image(&queued.scan_service_address, &queued.scan_job)
                .await
            {
                Ok(path) => path,
                Err(err) if is_no_images_available(&err) => {
                    debug!(
                        job_id = queued.scan_job.job_id,
                        retrieved,
                        "Scanner reported ClientErrorNoImagesAvailable; finished retrieving images"
                    );
                    break;
                }
                Err(err) => return Err(err),
            };

            let is_empty = tokio::fs::metadata(&image_path)
                .await
                .map(|m| m.len() == 0)
                .unwrap_or(true);
            if is_empty {
                let _ = tokio::fs::remove_file(&image_path).await;
                bail!("Scanner returned no image data after {retrieved} transferred image(s)");
            }

            retrieved += 1;
            let default_ext = queued
                .scan_job
                .document_format
                .as_deref()
                .map(format_to_extension)
                .unwrap_or("jpg")
                .to_string();
            let item = PostProcessItem {
                job_id: queued.scan_job.job_id,
                page_num: retrieved,
                raw_path: image_path,
                converter_name: queued.scan_job.image_converter.clone(),
                default_ext,
                timestamp: Local::now().format("%Y-%m-%d_%H%M%S").to_string(),
                backend: Arc::clone(&queued.backend),
            };

            if let Err(send_err) = post_tx.send(item).await {
                let _ = tokio::fs::remove_file(&send_err.0.raw_path).await;
                bail!("Image post-processor channel closed");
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

        let is_empty = tokio::fs::metadata(&converted_path)
            .await
            .map(|m| m.len() == 0)
            .unwrap_or(true);
        if is_empty {
            let _ = tokio::fs::remove_file(&converted_path).await;
            error!(
                job_id = item.job_id,
                page = item.page_num,
                "Converted image file is empty"
            );
            continue;
        }

        let ext = converted_path
            .extension()
            .and_then(|e| e.to_str())
            .filter(|e| !e.is_empty())
            .unwrap_or(item.default_ext.as_str());
        let target = output_dir.join(format!("{}.{ext}", item.timestamp));
        let src = converted_path.clone();

        let move_res = tokio::task::spawn_blocking(move || move_to_unique_file(&src, &target)).await;
        match move_res {
            Ok(Ok(saved_path)) => {
                info!(
                    job_id = item.job_id,
                    page = item.page_num,
                    path = %saved_path.display(),
                    "Saved scanned image"
                );
            }
            Ok(Err(err)) => {
                let _ = tokio::fs::remove_file(&converted_path).await;
                error!(
                    job_id = item.job_id,
                    page = item.page_num,
                    error = %err,
                    "Failed to save scanned image"
                );
            }
            Err(join_err) => {
                let _ = tokio::fs::remove_file(&converted_path).await;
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

fn is_no_images_available(err: &anyhow::Error) -> bool {
    err.downcast_ref::<SoapFaultError>()
        .is_some_and(|fault| fault.has_subcode(scan::NS, scan::fault::CLIENT_ERROR_NO_IMAGES_AVAILABLE))
}

fn should_cancel_on_error(err: &anyhow::Error) -> bool {
    let Some(fault) = err.downcast_ref::<SoapFaultError>() else {
        return true;
    };

    !matches!(
        fault.subcode_local(),
        Some(
            scan::fault::CLIENT_ERROR_NO_IMAGES_AVAILABLE
                | scan::fault::CLIENT_ERROR_JOB_CANCELLED
                | scan::fault::CLIENT_ERROR_JOB_CANCELED
                | scan::fault::CLIENT_ERROR_JOB_ID_NOT_FOUND
                | scan::fault::SERVER_ERROR_JOB_CANCELED
                | scan::fault::SERVER_ERROR_JOB_CANCELLED
        )
    )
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

        let mut ticket = device
            .scan_tickets
            .get(&client_context)
            .cloned()
            .unwrap_or_default();
        if let Some(src) = input_source {
            ticket.input_source = Some(src);
            if let Some(cfg) = &device.scanner_config {
                let supported = cfg.resolutions_for_source(ticket.input_source.as_deref());
                ticket.resolution = snap_resolution(ticket.resolution, supported);
            }
        }
        if ticket
            .input_source
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("ADF") || s.eq_ignore_ascii_case("ADFDuplex"))
        {
            ticket.images_to_transfer = 0;
        }

        let scanner = Arc::clone(&self.scanner);
        let tx = self.tx.clone();
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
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
                                backend: scanner,
                                completion_tx: None,
                            };
                            if tx.send(queued).await.is_ok() {
                                info!(job_id, device_id = %dev_id, "Added new scan job to process");
                            }
                        }
                        Err(err) => {
                            error!(device_id = %device.device_id, error = %err, "Failed to create scan job");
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
        backend: Arc<dyn ScannerBackend>,
    ) -> oneshot::Receiver<()> {
        if is_adf_source(ticket.input_source.as_deref()) {
            ticket.images_to_transfer = 0;
        }

        let (done_tx, done_rx) = oneshot::channel();
        let tx = self.tx.clone();
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => (),
                res = backend.create_scan_job(&device_address, "", "", &ticket) => {
                    match res {
                        Ok(scan_job) => {
                            let job_id = scan_job.job_id;
                            let queued = QueuedScanJob {
                                scan_service_address: device_address,
                                scan_job,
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
    use crate::host::test_support::{FakeScanner, sample_config, sample_device};
    use crate::models::{ScanTicket, Subscription};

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
        let (manager, rx) = ScanJobManager::new(cfg, Arc::clone(&repo), fake.clone(), cancel.clone());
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
        *fake.fault_after_images.lock().unwrap() = Some((
            2,
            scan::fault::CLIENT_ERROR_NO_IMAGES_AVAILABLE.to_string(),
        ));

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
        let (manager, rx) = ScanJobManager::new(cfg, Arc::clone(&repo), fake.clone(), cancel.clone());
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

        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        assert_eq!(fake.created_tickets.lock().unwrap()[0].images_to_transfer, 0);
        assert!(fake.cancelled.lock().unwrap().is_empty());

        // ClientErrorJobCancelled must NOT trigger CancelJob
        fake.retrieve_counter.store(0, Ordering::Relaxed);
        *fake.fault_after_images.lock().unwrap() = Some((
            0,
            scan::fault::CLIENT_ERROR_JOB_CANCELLED.to_string(),
        ));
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
        let (manager, rx) = ScanJobManager::new(cfg, Arc::clone(&repo), fake.clone(), cancel.clone());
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
}
