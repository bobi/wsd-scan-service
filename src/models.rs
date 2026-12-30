use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanDeviceMetadata {
    pub model_name: String,
    pub serial_number: String,
    pub scan_service_address: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanDestination {
    pub id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputSource {
    Platen,
    Adf,
    AdfDuplex,
    Other(String),
}

impl InputSource {
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("Platen") || trimmed.eq_ignore_ascii_case("Flatbed") {
            Self::Platen
        } else if trimmed.eq_ignore_ascii_case("ADF")
            || trimmed.eq_ignore_ascii_case("Automatic Document Feeder")
        {
            Self::Adf
        } else if trimmed.eq_ignore_ascii_case("ADFDuplex")
            || trimmed.eq_ignore_ascii_case("ADF Duplex")
        {
            Self::AdfDuplex
        } else {
            Self::Other(trimmed.to_string())
        }
    }

    pub fn is_adf(&self) -> bool {
        matches!(self, Self::Adf | Self::AdfDuplex)
    }

    pub fn as_wsd_str(&self) -> &str {
        match self {
            Self::Platen => "Platen",
            Self::Adf => "ADF",
            Self::AdfDuplex => "ADFDuplex",
            Self::Other(other) => other.as_str(),
        }
    }

    pub fn as_sane_str(&self) -> &str {
        match self {
            Self::Platen => "Flatbed",
            Self::Adf => "Automatic Document Feeder",
            Self::AdfDuplex => "ADF Duplex",
            Self::Other(other) => other.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTicket {
    pub format: String,
    pub quality: u32,
    pub input_source: Option<InputSource>,
    pub content_type: String,
    pub size_auto_detect: bool,
    pub images_to_transfer: u32,
    pub resolution: u32,
    pub image_converter: Option<String>,
}

impl Default for ScanTicket {
    fn default() -> Self {
        Self {
            format: "jfif".to_string(),
            quality: 100,
            input_source: None,
            content_type: "Photo".to_string(),
            size_auto_detect: true,
            images_to_transfer: 0,
            resolution: 300,
            image_converter: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScannerConfiguration {
    pub formats_supported: Vec<String>,
    pub compression_quality_range: Option<(u32, u32)>,
    pub content_types_supported: Vec<String>,
    pub document_size_auto_detect_supported: Option<bool>,
    pub platen_resolutions: Vec<u32>,
    pub adf_resolutions: Vec<u32>,
}

impl ScannerConfiguration {
    /// Returns the supported square DPIs for the given input source (falling back to platen
    /// resolutions when ADF resolutions are absent).
    pub fn resolutions_for_source(&self, source: Option<&InputSource>) -> &[u32] {
        let is_adf = source.is_some_and(InputSource::is_adf);
        if is_adf && !self.adf_resolutions.is_empty() {
            &self.adf_resolutions
        } else {
            &self.platen_resolutions
        }
    }
}

/// Snaps `requested` DPI to the nearest scanner-supported value `>= requested`, or to the highest
/// supported value when `requested` exceeds the scanner's maximum. Returns `requested` unchanged
/// when `supported` is empty.
pub fn snap_resolution(requested: u32, supported: &[u32]) -> u32 {
    supported
        .iter()
        .copied()
        .filter(|&dpi| dpi >= requested)
        .min()
        .or_else(|| supported.iter().copied().max())
        .unwrap_or(requested)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanJob {
    pub job_id: u32,
    pub job_token: String,
    pub images_to_transfer: u32,
    pub document_format: Option<String>,
    pub image_converter: Option<String>,
}

/// Maps a WSD `FormatValue` (e.g. `jfif`, `exif`, `png`, `tiff-single-uncompressed`) to a file extension.
pub fn format_to_extension(format: &str) -> &'static str {
    match format.trim().to_ascii_lowercase().as_str() {
        "jfif" | "exif" | "jpeg" | "jpg" => "jpg",
        "png" => "png",
        "dib" | "bmp" => "bmp",
        "xps" => "xps",
        "jp2" | "jpx" => "jp2",
        f if f.starts_with("tiff") => "tif",
        f if f.starts_with("pdf") => "pdf",
        _ => "jpg",
    }
}

/// Picks a scan format supported by the scanner, honoring an explicit request when supported.
pub fn select_preferred_format(requested: Option<&str>, supported: &[String]) -> String {
    if let Some(req) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        if supported.is_empty() {
            return req.to_string();
        }
        if let Some(exact) = supported.iter().find(|s| s.eq_ignore_ascii_case(req)) {
            return exact.clone();
        }
    }

    const PREFERRED: &[&str] = &[
        "jfif",
        "exif",
        "png",
        "tiff-single-uncompressed",
        "tiff-single-jpeg-tn2",
        "dib",
    ];
    for pref in PREFERRED {
        if let Some(exact) = supported.iter().find(|s| s.eq_ignore_ascii_case(pref)) {
            return exact.clone();
        }
    }

    supported
        .first()
        .cloned()
        .unwrap_or_else(|| "jfif".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubscriptionEventType {
    ScanAvailableEvent,
    ScannerElementsChangeEvent,
    ScannerStatusSummaryEvent,
    ScannerStatusConditionEvent,
    ScannerStatusConditionClearedEvent,
    JobStatusEvent,
    JobEndStateEvent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    /// Server-side display/correlation ID (from `wse:Identifier` if present, otherwise `manager_address`).
    pub identifier: String,
    /// Client-generated `wse:Identifier` sent in `NotifyTo`/`EndTo` ReferenceParameters for callback correlation.
    pub client_identifier: String,
    /// Target `<wse:SubscriptionManager>/<wsa:Address>` for `Renew` and `Unsubscribe`.
    pub manager_address: String,
    /// Serialized SOAP header blocks copied verbatim from `ReferenceProperties` and `ReferenceParameters`.
    pub reference_headers_xml: String,
    pub expires: DateTime<Utc>,
    /// Key: ClientContext (profile ID), Value: DestinationToken
    pub destination_tokens: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSequence {
    pub instance_id: u32,
    pub sequence_id: Option<String>,
    pub message_number: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub device_id: String,
    pub device_type: String,
    pub mex_address: String,
    pub scan_service_address: String,
    pub model_name: String,
    pub serial_number: String,
    pub instance_id: u32,
    pub last_message_numbers: HashMap<Option<String>, u32>,
    pub metadata_version: u32,
    pub subscriptions: HashMap<SubscriptionEventType, Subscription>,
    pub scanner_config: Option<ScannerConfiguration>,
    /// Key: ClientContext (profile ID), Value: ScanTicket
    pub scan_tickets: HashMap<String, ScanTicket>,
    pub scan_destinations: Vec<ScanDestination>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetrievedImage {
    /// Path to a temporary file containing the retrieved image; caller owns and must delete it.
    File(PathBuf),
    /// Scanner indicated that no more images are available for the job (e.g. ADF empty).
    NoMoreImages,
}

#[derive(Debug, thiserror::Error)]
pub enum RetrieveImageError {
    /// The scan job was already cancelled or closed on the scanner; callers should not send CancelJob.
    #[error("Scan job is no longer active: {0}")]
    JobAlreadyClosed(anyhow::Error),
    /// Any other transport, protocol, or backend error.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl RetrieveImageError {
    pub fn should_cancel_job(&self) -> bool {
        !matches!(self, Self::JobAlreadyClosed(_))
    }
}

/// WSD device management protocol operations (WS-Transfer metadata, WSD Scan config, WS-Eventing).
#[async_trait]
pub trait WsdDeviceClient: Send + Sync {
    async fn subscribe(
        &self,
        scan_service_address: &str,
        event_type: SubscriptionEventType,
        scan_destinations: &[ScanDestination],
    ) -> Result<Subscription>;

    async fn renew_subscription(&self, subscription: &Subscription) -> Result<DateTime<Utc>>;

    async fn unsubscribe(&self, subscription: &Subscription) -> Result<()>;

    async fn get_scan_device_metadata(
        &self,
        device_id: &str,
        mex_address: &str,
    ) -> Result<ScanDeviceMetadata>;

    /// Queries `GetScannerElements(ScannerConfiguration)` if supported by the backend.
    async fn get_scanner_configuration(
        &self,
        _scan_service_address: &str,
    ) -> Result<Option<ScannerConfiguration>> {
        Ok(None)
    }
}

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

#[async_trait]
pub trait DeviceHandler: Send + Sync {
    async fn add_device(
        &self,
        device_id: String,
        mex_addresses: Vec<String>,
        device_type: String,
        app_sequence: AppSequence,
        metadata_version: u32,
    ) -> Result<()>;

    async fn remove_device(&self, device_id: String, app_sequence: AppSequence) -> Result<()>;
}

pub trait ScanJobStarter: Send + Sync {
    fn start_new_job(
        &self,
        device_address: Option<String>,
        client_subscription_id: Option<String>,
        client_context: String,
        scan_identifier: String,
        input_source: Option<String>,
    );
}

/// Starts a scan job directly against a target scanner address and backend (used by Canon MFNP).
/// The returned receiver resolves once the scanner transfer finishes (while background post-processing may continue).
pub trait DirectScanJobStarter: Send + Sync {
    fn start_direct_job(
        &self,
        device_id: String,
        device_address: String,
        ticket: ScanTicket,
        backend: std::sync::Arc<dyn ScanExecutor>,
    ) -> tokio::sync::oneshot::Receiver<()>;
}

#[async_trait]
pub trait SubscriptionEndHandler: Send + Sync {
    async fn handle_subscription_end(
        &self,
        device_address: Option<String>,
        client_subscription_id: Option<String>,
        subscription_id: Option<String>,
        status: Option<String>,
        reason: Option<String>,
    );
}
