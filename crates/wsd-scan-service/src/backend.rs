use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sane_scan::SaneScanner;
use wsd_scan::{
    RetrieveImageError, RetrievedImage, ScanDestination, ScanDeviceMetadata, ScanJob, ScanTicket,
    ScannerConfiguration, Subscription, SubscriptionEventType, WsdClient, WsdDeviceClient,
};

use crate::config::{AppConfig, DEFAULT_TIMEOUT_SECS, SaneConfig};
use crate::converter::ImageConverterService;

/// Scan job execution and image retrieval/post-processing backend (WSD Scan or SANE).
#[async_trait]
pub trait ScanExecutor: Send + Sync {
    async fn create_scan_job(
        &self,
        scan_service_address: &str,
        scan_identifier: &str,
        destination_token: &str,
        scan_ticket: &ScanTicket,
    ) -> Result<ScanJob>;

    async fn cancel_scan_job(&self, scan_service_address: &str, scan_job: &ScanJob) -> Result<()>;

    /// Retrieves the next page into a temp file, or reports [`RetrievedImage::NoMoreImages`].
    async fn retrieve_image(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
    ) -> std::result::Result<RetrievedImage, RetrieveImageError>;

    /// Runs optional post-processing/conversion on a retrieved raw image file.
    /// Takes ownership of `input_path` and returns the resulting file path.
    async fn convert_image(
        &self,
        input_path: PathBuf,
        _converter_name: Option<&str>,
    ) -> Result<PathBuf> {
        Ok(input_path)
    }
}

/// Starts a scan job directly against a target scanner address and backend (used by Canon MFNP).
/// The returned receiver resolves once the scanner transfer finishes (while background post-processing may continue).
pub trait DirectScanJobStarter: Send + Sync {
    fn start_direct_job(
        &self,
        device_id: String,
        device_address: String,
        ticket: ScanTicket,
        backend: Arc<dyn ScanExecutor>,
    ) -> tokio::sync::oneshot::Receiver<()>;
}

/// WSD Scan protocol client and [`ScanExecutor`] (uses `WsdClient` and `[wsd].converters`).
pub struct WsScanner {
    wsd: WsdClient,
    converter: ImageConverterService,
    config: Arc<AppConfig>,
}

impl WsScanner {
    pub fn new(
        wsd: WsdClient,
        converter: ImageConverterService,
        config: Arc<AppConfig>,
    ) -> Self {
        Self {
            wsd,
            converter,
            config,
        }
    }
}

#[async_trait]
impl WsdDeviceClient for WsScanner {
    async fn subscribe(
        &self,
        scan_service_address: &str,
        event_type: SubscriptionEventType,
        scan_destinations: &[ScanDestination],
    ) -> Result<Subscription> {
        self.wsd
            .subscribe(scan_service_address, event_type, scan_destinations)
            .await
    }

    async fn renew_subscription(&self, subscription: &Subscription) -> Result<DateTime<Utc>> {
        self.wsd.renew_subscription(subscription).await
    }

    async fn unsubscribe(&self, subscription: &Subscription) -> Result<()> {
        self.wsd.unsubscribe(subscription).await
    }

    async fn get_scan_device_metadata(
        &self,
        device_id: &str,
        mex_address: &str,
    ) -> Result<ScanDeviceMetadata> {
        self.wsd
            .get_scan_device_metadata(device_id, mex_address)
            .await
    }

    async fn get_scanner_configuration(
        &self,
        scan_service_address: &str,
    ) -> Result<Option<ScannerConfiguration>> {
        if !self.config.uses_wsd_backend() {
            return Ok(None);
        }
        self.wsd
            .get_scanner_configuration(scan_service_address)
            .await
    }
}

#[async_trait]
impl ScanExecutor for WsScanner {
    async fn create_scan_job(
        &self,
        scan_service_address: &str,
        scan_identifier: &str,
        destination_token: &str,
        scan_ticket: &ScanTicket,
    ) -> Result<ScanJob> {
        let mut job = self
            .wsd
            .create_scan_job(
                scan_service_address,
                scan_identifier,
                destination_token,
                scan_ticket,
            )
            .await?;
        job.image_converter = scan_ticket.image_converter.clone();
        Ok(job)
    }

    async fn cancel_scan_job(&self, scan_service_address: &str, scan_job: &ScanJob) -> Result<()> {
        self.wsd
            .cancel_scan_job(scan_service_address, scan_job)
            .await
    }

    async fn retrieve_image(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
    ) -> std::result::Result<RetrievedImage, RetrieveImageError> {
        self.wsd
            .retrieve_image_to_temp(scan_service_address, scan_job, &std::env::temp_dir())
            .await
    }

    async fn convert_image(
        &self,
        input_path: PathBuf,
        converter_name: Option<&str>,
    ) -> Result<PathBuf> {
        let converters = self.config.wsd.as_ref().map(|w| &w.converters);
        let timeout_secs = self
            .config
            .wsd
            .as_ref()
            .map(|w| w.timeout)
            .unwrap_or(DEFAULT_TIMEOUT_SECS);

        self.converter
            .transform(
                input_path,
                converter_name,
                converters,
                Duration::from_secs(timeout_secs),
            )
            .await
    }
}

/// SANE [`ScanExecutor`] used by profiles routed to `backend = "sane"` and by Canon MFNP push-scan jobs.
pub struct SaneScannerBackend {
    sane: Arc<SaneScanner>,
    converter: ImageConverterService,
    sane_config: Option<SaneConfig>,
}

impl SaneScannerBackend {
    pub fn new(
        sane: Arc<SaneScanner>,
        converter: ImageConverterService,
        sane_config: Option<SaneConfig>,
    ) -> Self {
        Self {
            sane,
            converter,
            sane_config,
        }
    }
}

#[async_trait]
impl ScanExecutor for SaneScannerBackend {
    async fn create_scan_job(
        &self,
        _scan_service_address: &str,
        _scan_identifier: &str,
        _destination_token: &str,
        scan_ticket: &ScanTicket,
    ) -> Result<ScanJob> {
        let mut job = self.sane.create_scan_job(scan_ticket);
        job.image_converter = scan_ticket.image_converter.clone();
        Ok(job)
    }

    async fn cancel_scan_job(&self, _scan_service_address: &str, scan_job: &ScanJob) -> Result<()> {
        self.sane.cancel_scan_job(scan_job);
        Ok(())
    }

    async fn retrieve_image(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
    ) -> std::result::Result<RetrievedImage, RetrieveImageError> {
        self.sane
            .retrieve_image(scan_service_address, scan_job)
            .await
    }

    async fn convert_image(
        &self,
        input_path: PathBuf,
        converter_name: Option<&str>,
    ) -> Result<PathBuf> {
        let converters = self.sane_config.as_ref().map(|s| &s.converters);
        let timeout_secs = self
            .sane_config
            .as_ref()
            .map(|s| s.timeout)
            .unwrap_or(DEFAULT_TIMEOUT_SECS);
        self.converter
            .transform(
                input_path,
                converter_name,
                converters,
                Duration::from_secs(timeout_secs),
            )
            .await
    }
}
