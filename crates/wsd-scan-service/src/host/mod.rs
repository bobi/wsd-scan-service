pub mod device_manager;
pub mod file_utils;
pub mod removal_tracker;
pub mod repository;
pub mod scan_job_manager;
pub mod subscription_renew;

pub use repository::Device;

#[cfg(test)]
pub(crate) mod test_support {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use anyhow::Result;
    use async_trait::async_trait;
    use chrono::{DateTime, Duration as ChronoDuration, Utc};

    use crate::backend::ScanExecutor;
    use crate::config::{AppConfig, DiscoveryConfig, MenuMode, ScanBackend, ScanProfile};
    use crate::host::Device;
    use wsd_scan::{
        RetrieveImageError, RetrievedImage, ScanDestination, ScanDeviceMetadata, ScanJob,
        ScanTicket, ScannerConfiguration, Subscription, SubscriptionEventType, WsdDeviceClient,
    };

    #[derive(Clone, Copy)]
    pub(crate) enum FakeRetrieveFault {
        NoMoreImages,
        JobAlreadyClosed,
    }

    #[derive(Default)]
    pub(crate) struct FakeScanner {
        pub(crate) sub_counter: AtomicU32,
        pub(crate) unsubscribed: Mutex<Vec<(String, String)>>,
        pub(crate) renewed: Mutex<Vec<String>>,
        pub(crate) renew_fault_subcode: Mutex<Option<String>>,
        pub(crate) cancelled: Mutex<Vec<u32>>,
        pub(crate) created_tickets: Mutex<Vec<ScanTicket>>,
        pub(crate) retrieve_counter: AtomicU32,
        pub(crate) convert_counter: AtomicU32,
        pub(crate) convert_delay_ms: AtomicU32,
        pub(crate) return_empty_file: AtomicBool,
        pub(crate) images_per_job: AtomicU32,
        pub(crate) fault_after_images: Mutex<Option<(u32, FakeRetrieveFault)>>,
        pub(crate) scanner_config: Mutex<Option<ScannerConfiguration>>,
    }

    impl FakeScanner {
        pub(crate) fn new() -> Self {
            Self {
                images_per_job: AtomicU32::new(1),
                ..Default::default()
            }
        }
    }

    #[async_trait]
    impl WsdDeviceClient for FakeScanner {
        async fn subscribe(
            &self,
            scan_service_address: &str,
            _event_type: SubscriptionEventType,
            scan_destinations: &[ScanDestination],
        ) -> Result<Subscription> {
            let idx = self.sub_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let tokens = scan_destinations
                .iter()
                .map(|d| (d.id.clone(), format!("tok-{}", d.id)))
                .collect();
            Ok(Subscription {
                identifier: format!("sub-{idx}"),
                client_identifier: format!("client-sub-{idx}"),
                manager_address: scan_service_address.to_string(),
                reference_headers_xml: format!(
                    r#"<wse:Identifier xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing">sub-{idx}</wse:Identifier>"#
                ),
                expires: Utc::now() + ChronoDuration::minutes(5),
                destination_tokens: tokens,
            })
        }

        async fn renew_subscription(&self, subscription: &Subscription) -> Result<DateTime<Utc>> {
            if let Some(subcode) = self.renew_fault_subcode.lock().unwrap().clone() {
                return Err(wsd_scan::SoapFaultError {
                    code: Some("s:Sender".to_string()),
                    subcode: Some(format!("wse:{subcode}")),
                    subcode_namespace: Some(wsd_scan::wsd::eventing::NS.to_string()),
                    subcode_local: Some(subcode),
                    reason: Some("Simulated renew fault".to_string()),
                    detail: None,
                }
                .into());
            }
            self.renewed
                .lock()
                .unwrap()
                .push(subscription.identifier.clone());
            Ok(Utc::now() + ChronoDuration::minutes(10))
        }

        async fn unsubscribe(&self, subscription: &Subscription) -> Result<()> {
            self.unsubscribed.lock().unwrap().push((
                subscription.manager_address.clone(),
                subscription.identifier.clone(),
            ));
            Ok(())
        }

        async fn get_scan_device_metadata(
            &self,
            _device_id: &str,
            _mex_address: &str,
        ) -> Result<ScanDeviceMetadata> {
            Ok(ScanDeviceMetadata {
                model_name: "Test Scanner".to_string(),
                serial_number: "SN-001".to_string(),
                scan_service_address: "http://192.168.1.50:80/wsd/scan".to_string(),
            })
        }

        async fn get_scanner_configuration(
            &self,
            _scan_service_address: &str,
        ) -> Result<Option<ScannerConfiguration>> {
            Ok(self.scanner_config.lock().unwrap().clone())
        }
    }

    #[async_trait]
    impl ScanExecutor for FakeScanner {
        async fn create_scan_job(
            &self,
            _scan_service_address: &str,
            _scan_identifier: &str,
            _destination_token: &str,
            scan_ticket: &ScanTicket,
        ) -> Result<ScanJob> {
            self.created_tickets
                .lock()
                .unwrap()
                .push(scan_ticket.clone());
            Ok(ScanJob {
                job_id: 42,
                job_token: "job-tok".to_string(),
                images_to_transfer: self.images_per_job.load(Ordering::Relaxed),
                document_format: Some(scan_ticket.format.clone()),
                image_converter: None,
            })
        }

        async fn cancel_scan_job(
            &self,
            _scan_service_address: &str,
            scan_job: &ScanJob,
        ) -> Result<()> {
            self.cancelled.lock().unwrap().push(scan_job.job_id);
            Ok(())
        }

        async fn retrieve_image(
            &self,
            _scan_service_address: &str,
            _scan_job: &ScanJob,
        ) -> std::result::Result<RetrievedImage, RetrieveImageError> {
            let idx = self.retrieve_counter.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some((after, fault)) = *self.fault_after_images.lock().unwrap()
                && idx > after
            {
                return match fault {
                    FakeRetrieveFault::NoMoreImages => Ok(RetrievedImage::NoMoreImages),
                    FakeRetrieveFault::JobAlreadyClosed => Err(
                        RetrieveImageError::JobAlreadyClosed(anyhow::anyhow!("Simulated cancel")),
                    ),
                };
            }
            let ext = if idx == 2 { ".png" } else { "" };
            let path =
                std::env::temp_dir().join(format!("rust-wsd-img-{}{}", uuid::Uuid::new_v4(), ext));
            if self.return_empty_file.load(Ordering::Relaxed) {
                std::fs::write(&path, []).map_err(anyhow::Error::from)?;
            } else {
                std::fs::write(&path, [0xFFu8, 0xD8, 0xFF, idx as u8])
                    .map_err(anyhow::Error::from)?;
            }
            Ok(RetrievedImage::File(path))
        }

        async fn convert_image(
            &self,
            input_path: PathBuf,
            _converter_name: Option<&str>,
        ) -> Result<PathBuf> {
            let delay_ms = self.convert_delay_ms.load(Ordering::Relaxed);
            if delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms as u64)).await;
            }
            self.convert_counter.fetch_add(1, Ordering::Relaxed);
            Ok(input_path)
        }
    }

    pub(crate) fn sample_device(id: &str, mex: &str) -> Device {
        Device {
            device_id: id.to_string(),
            device_type: "ScanDeviceType".to_string(),
            mex_address: mex.to_string(),
            scan_service_address: "http://192.168.1.50:80/wsd/scan".to_string(),
            model_name: "Canon MF220".to_string(),
            serial_number: "RUV39748".to_string(),
            instance_id: 1,
            last_message_numbers: HashMap::new(),
            metadata_version: 1,
            subscriptions: HashMap::new(),
            scanner_config: None,
            scan_tickets: HashMap::new(),
            scan_destinations: vec![],
        }
    }

    pub(crate) fn sample_config(output_dir: String) -> AppConfig {
        AppConfig {
            ip: "127.0.0.1".to_string(),
            port: 5000,
            output_dir,
            endpoint: "/wsd/scan".to_string(),
            menu: MenuMode::Wsd,
            backend: ScanBackend::Wsd,
            profiles: vec![ScanProfile {
                id: "profile-1".to_string(),
                name: "Scan 300".to_string(),
                resolution: 300,
                source: None,
                mode: None,
                format: None,
                converter: None,
                backend: None,
            }],
            subscription_ttl: 300,
            removal_grace_ms: 40,
            renew_check_interval: 10,
            renew_threshold: 60,
            sane: None,
            wsd: None,
            mfnp: None,
            discovery: DiscoveryConfig::default(),
        }
    }
}
