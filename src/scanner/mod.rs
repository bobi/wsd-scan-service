pub mod callback;
pub mod converter;
pub mod process;
pub mod sane;
pub mod ws_eventing;
pub mod ws_scan;
pub mod ws_transfer;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::config::{AppConfig, DEFAULT_TIMEOUT_SECS};
use crate::models::{
    ScanDestination, ScanDeviceMetadata, ScanJob, ScanTicket, ScannerBackend, ScannerConfiguration,
    Subscription, SubscriptionEventType,
};
use crate::scanner::converter::ImageConverterService;
use crate::scanner::sane::SaneScanner;
use crate::scanner::ws_eventing::WsEventingClient;
use crate::scanner::ws_scan::WsScanClient;
use crate::scanner::ws_transfer::WsTransferClient;
use crate::soap::client::SoapHttpClient;

pub struct WsScanner {
    eventing: WsEventingClient,
    transfer: WsTransferClient,
    ws_scan: WsScanClient,
    sane: Arc<SaneScanner>,
    converter: ImageConverterService,
    config: AppConfig,
}

impl WsScanner {
    pub fn new(
        soap: SoapHttpClient,
        sane: Arc<SaneScanner>,
        converter: ImageConverterService,
        config: AppConfig,
    ) -> Self {
        let ws_scan = WsScanClient::new(soap.clone(), config.wsd.as_ref());
        let eventing = WsEventingClient::new(soap.clone(), config.clone());
        let transfer = WsTransferClient::new(soap);
        Self {
            eventing,
            transfer,
            ws_scan,
            sane,
            converter,
            config,
        }
    }

    fn use_sane_backend(&self) -> bool {
        self.config.sane.as_ref().is_some_and(|s| s.enabled)
    }
}

#[async_trait]
impl ScannerBackend for WsScanner {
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
        if self.use_sane_backend() {
            return Ok(None);
        }
        self.ws_scan
            .get_scanner_configuration(scan_service_address)
            .await
    }

    async fn create_scan_job(
        &self,
        scan_service_address: &str,
        scan_identifier: &str,
        destination_token: &str,
        scan_ticket: &ScanTicket,
    ) -> Result<ScanJob> {
        let mut job = if self.use_sane_backend() {
            self.sane.create_scan_job(scan_ticket)
        } else {
            self.ws_scan
                .create_scan_job(
                    scan_service_address,
                    scan_identifier,
                    destination_token,
                    scan_ticket,
                )
                .await?
        };
        job.image_converter = scan_ticket.image_converter.clone();
        Ok(job)
    }

    async fn cancel_scan_job(&self, scan_service_address: &str, scan_job: &ScanJob) -> Result<()> {
        if self.use_sane_backend() {
            self.sane.cancel_scan_job(scan_job);
            Ok(())
        } else {
            self.ws_scan
                .cancel_scan_job(scan_service_address, scan_job)
                .await
        }
    }

    async fn retrieve_image(&self, scan_service_address: &str, scan_job: &ScanJob) -> Result<PathBuf> {
        if self.use_sane_backend() {
            self.sane
                .retrieve_image(scan_service_address, scan_job)
                .await
        } else {
            self.ws_scan
                .retrieve_image(scan_service_address, scan_job)
                .await
        }
    }

    async fn convert_image(
        &self,
        input_path: PathBuf,
        converter_name: Option<&str>,
    ) -> Result<PathBuf> {
        let (converters, timeout_secs) = if self.use_sane_backend() {
            (
                self.config.sane.as_ref().map(|s| &s.converters),
                self.config
                    .sane
                    .as_ref()
                    .map(|s| s.timeout)
                    .unwrap_or(DEFAULT_TIMEOUT_SECS),
            )
        } else {
            (
                self.config.wsd.as_ref().map(|w| &w.converters),
                self.config
                    .wsd
                    .as_ref()
                    .map(|w| w.timeout)
                    .unwrap_or(DEFAULT_TIMEOUT_SECS),
            )
        };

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
