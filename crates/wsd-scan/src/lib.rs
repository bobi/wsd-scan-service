#[cfg(feature = "callback")]
pub mod callback;
#[cfg(feature = "discovery")]
pub mod discovery;
pub mod eventing;
pub mod scan;
pub mod soap;
pub mod transfer;
pub mod types;
pub mod wsd;

use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};

pub use eventing::{EventingConfig, WsEventingClient, format_http_endpoint};
pub use scan::{DEFAULT_SCAN_TIMEOUT, WsScanClient};
pub use soap::SoapFaultError;
pub use soap::client::SoapHttpClient;
pub use transfer::WsTransferClient;
pub use types::{
    AppSequence, DeviceHandler, InputSource, RetrieveImageError, RetrievedImage,
    RetrievedImageBytes, ScanDestination, ScanDeviceMetadata, ScanJob, ScanJobStarter, ScanTicket,
    ScannerConfiguration, Subscription, SubscriptionEndHandler, SubscriptionEventType,
    WsdDeviceClient, extract_device_address, format_to_extension, select_preferred_format,
    snap_resolution,
};

#[cfg(feature = "callback")]
pub use callback::build_callback_router;
#[cfg(feature = "discovery")]
pub use discovery::{DiscoveryConfig, DiscoveryEvent, DuplicateDetector, WsdUdpSocket, run_discovery};

/// High-level facade combining WS-Transfer, WS-Eventing, and WSD Scan over a shared [`SoapHttpClient`].
#[derive(Clone)]
pub struct WsdClient {
    soap: SoapHttpClient,
    transfer: WsTransferClient,
    eventing: WsEventingClient,
    scan: WsScanClient,
}

impl WsdClient {
    pub fn new(eventing_config: EventingConfig, scan_timeout: Duration) -> Result<Self> {
        let soap = SoapHttpClient::new()?;
        Ok(Self::with_soap(soap, eventing_config, scan_timeout))
    }

    pub fn with_soap(
        soap: SoapHttpClient,
        eventing_config: EventingConfig,
        scan_timeout: Duration,
    ) -> Self {
        let transfer = WsTransferClient::new(soap.clone());
        let eventing = WsEventingClient::new(soap.clone(), eventing_config);
        let scan = WsScanClient::new(soap.clone(), scan_timeout);
        Self {
            soap,
            transfer,
            eventing,
            scan,
        }
    }

    pub fn soap(&self) -> &SoapHttpClient {
        &self.soap
    }

    pub fn transfer(&self) -> &WsTransferClient {
        &self.transfer
    }

    pub fn eventing(&self) -> &WsEventingClient {
        &self.eventing
    }

    pub fn scan(&self) -> &WsScanClient {
        &self.scan
    }

    pub async fn get_scan_device_metadata(
        &self,
        device_id: &str,
        mex_address: &str,
    ) -> Result<ScanDeviceMetadata> {
        self.transfer
            .get_scan_device_metadata(device_id, mex_address)
            .await
    }

    pub async fn get_scanner_configuration(
        &self,
        scan_service_address: &str,
    ) -> Result<Option<ScannerConfiguration>> {
        self.scan
            .get_scanner_configuration(scan_service_address)
            .await
    }

    pub async fn subscribe(
        &self,
        scan_service_address: &str,
        event_type: SubscriptionEventType,
        destinations: &[ScanDestination],
    ) -> Result<Subscription> {
        self.eventing
            .subscribe(scan_service_address, event_type, destinations)
            .await
    }

    pub async fn renew_subscription(&self, subscription: &Subscription) -> Result<DateTime<Utc>> {
        self.eventing.renew(subscription).await
    }

    pub async fn unsubscribe(&self, subscription: &Subscription) -> Result<()> {
        self.eventing.unsubscribe(subscription).await
    }

    pub async fn create_scan_job(
        &self,
        scan_service_address: &str,
        scan_identifier: &str,
        destination_token: &str,
        ticket: &ScanTicket,
    ) -> Result<ScanJob> {
        self.scan
            .create_scan_job(
                scan_service_address,
                scan_identifier,
                destination_token,
                ticket,
            )
            .await
    }

    pub async fn cancel_scan_job(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
    ) -> Result<()> {
        self.scan
            .cancel_scan_job(scan_service_address, scan_job)
            .await
    }

    pub async fn retrieve_image_bytes(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
    ) -> std::result::Result<RetrievedImageBytes, RetrieveImageError> {
        self.scan
            .retrieve_image_bytes(scan_service_address, scan_job)
            .await
    }

    pub async fn retrieve_image_to_file(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
        target_path: &Path,
    ) -> std::result::Result<RetrievedImage, RetrieveImageError> {
        self.scan
            .retrieve_image_to_file(scan_service_address, scan_job, target_path)
            .await
    }

    pub async fn retrieve_image_to_temp(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
        temp_dir: &Path,
    ) -> std::result::Result<RetrievedImage, RetrieveImageError> {
        self.scan
            .retrieve_image_to_temp(scan_service_address, scan_job, temp_dir)
            .await
    }
}

#[async_trait]
impl WsdDeviceClient for WsdClient {
    async fn subscribe(
        &self,
        scan_service_address: &str,
        event_type: SubscriptionEventType,
        scan_destinations: &[ScanDestination],
    ) -> Result<Subscription> {
        self.eventing
            .subscribe(scan_service_address, event_type, scan_destinations)
            .await
    }

    async fn renew_subscription(&self, subscription: &Subscription) -> Result<DateTime<Utc>> {
        self.eventing.renew(subscription).await
    }

    async fn unsubscribe(&self, subscription: &Subscription) -> Result<()> {
        self.eventing.unsubscribe(subscription).await
    }

    async fn get_scan_device_metadata(
        &self,
        device_id: &str,
        mex_address: &str,
    ) -> Result<ScanDeviceMetadata> {
        self.transfer
            .get_scan_device_metadata(device_id, mex_address)
            .await
    }

    async fn get_scanner_configuration(
        &self,
        scan_service_address: &str,
    ) -> Result<Option<ScannerConfiguration>> {
        self.scan
            .get_scanner_configuration(scan_service_address)
            .await
    }
}
