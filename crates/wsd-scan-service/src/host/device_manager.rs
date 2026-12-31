use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;

use anyhow::{Result, bail};
use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

use crate::config::{AppConfig, ScanBackend, ScanProfile};
use crate::host::Device;
use crate::host::removal_tracker::DeviceRemovalTracker;
use crate::host::repository::DeviceRepository;
use wsd_scan::wsd::eventing;
use wsd_scan::{
    AppSequence, DeviceHandler, InputSource, ScanDestination, ScanDeviceMetadata, ScanTicket,
    ScannerConfiguration, Subscription, SubscriptionEndHandler, SubscriptionEventType,
    WsdDeviceClient, select_preferred_format, snap_resolution,
};

pub struct DeviceManager {
    config: Arc<AppConfig>,
    repository: Arc<DeviceRepository>,
    removal_tracker: Arc<DeviceRemovalTracker>,
    scanner: Arc<dyn WsdDeviceClient>,
    scan_destinations: Vec<ScanDestination>,
    device_locks: StdMutex<HashMap<String, Weak<AsyncMutex<()>>>>,
    retry_delay: Duration,
}

impl DeviceManager {
    pub fn new(
        config: Arc<AppConfig>,
        repository: Arc<DeviceRepository>,
        removal_tracker: Arc<DeviceRemovalTracker>,
        scanner: Arc<dyn WsdDeviceClient>,
    ) -> Self {
        let scan_destinations = config
            .profiles
            .iter()
            .map(|p| ScanDestination {
                id: p.id.clone(),
                display_name: p.name.clone(),
            })
            .collect();

        Self {
            config,
            repository,
            removal_tracker,
            scanner,
            scan_destinations,
            device_locks: StdMutex::new(HashMap::new()),
            retry_delay: Duration::from_secs(3),
        }
    }

    pub fn with_retry_delay(mut self, retry_delay: Duration) -> Self {
        self.retry_delay = retry_delay;
        self
    }

    fn device_lock(&self, device_id: &str) -> Arc<AsyncMutex<()>> {
        let mut guard = self.device_locks.lock().expect("device locks poisoned");
        if let Some(existing) = guard.get(device_id).and_then(Weak::upgrade) {
            return existing;
        }
        guard.retain(|_, weak| weak.strong_count() > 0);
        let lock = Arc::new(AsyncMutex::new(()));
        guard.insert(device_id.to_string(), Arc::downgrade(&lock));
        lock
    }

    async fn fetch_metadata_from_any(
        &self,
        device_id: &str,
        mex_addresses: &[String],
    ) -> Result<(String, ScanDeviceMetadata)> {
        let mut last_err = None;
        for addr in mex_addresses {
            match self.scanner.get_scan_device_metadata(device_id, addr).await {
                Ok(meta) => return Ok((addr.clone(), meta)),
                Err(err) => {
                    debug!(%device_id, mex_address = %addr, error = %err, "WS-Transfer Get failed on candidate XAddr");
                    last_err = Some(err);
                }
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => bail!("No XAddrs provided for device {device_id}"),
        }
    }

    async fn add_or_update_device(
        &self,
        device_id: &str,
        mex_addresses: &[String],
        device_type: &str,
        app_sequence: &AppSequence,
        metadata_version: u32,
    ) -> Result<()> {
        let lock = self.device_lock(device_id);
        let _guard = lock.lock().await;

        if let Some(existing) = self.repository.get_by_id(device_id) {
            self.update_device(existing, mex_addresses, app_sequence, metadata_version)
                .await
        } else {
            self.add_new_device(
                device_id,
                mex_addresses,
                device_type,
                app_sequence,
                metadata_version,
            )
            .await
        }
    }

    async fn fetch_scanner_configuration(
        &self,
        device_id: &str,
        scan_service_address: &str,
    ) -> Option<ScannerConfiguration> {
        match self
            .scanner
            .get_scanner_configuration(scan_service_address)
            .await
        {
            Ok(Some(cfg)) => {
                debug!(
                    %device_id,
                    formats = ?cfg.formats_supported,
                    quality_range = ?cfg.compression_quality_range,
                    auto_detect = ?cfg.document_size_auto_detect_supported,
                    platen_dpi = ?cfg.platen_resolutions,
                    adf_dpi = ?cfg.adf_resolutions,
                    "Fetched WSD ScannerConfiguration"
                );
                Some(cfg)
            }
            Ok(None) => None,
            Err(err) => {
                warn!(
                    %device_id,
                    error = %err,
                    "GetScannerElements(ScannerConfiguration) failed; using default scan ticket parameters"
                );
                None
            }
        }
    }

    async fn add_new_device(
        &self,
        device_id: &str,
        mex_addresses: &[String],
        device_type: &str,
        app_sequence: &AppSequence,
        metadata_version: u32,
    ) -> Result<()> {
        let (mex_address, metadata) = self.fetch_metadata_from_any(device_id, mex_addresses).await?;

        let scanner_config = self
            .fetch_scanner_configuration(device_id, &metadata.scan_service_address)
            .await;

        let subscription = self
            .scanner
            .subscribe(
                &metadata.scan_service_address,
                SubscriptionEventType::ScanAvailableEvent,
                &self.scan_destinations,
            )
            .await?;

        let mut subscriptions = HashMap::new();
        subscriptions.insert(SubscriptionEventType::ScanAvailableEvent, subscription);

        let scan_tickets = build_scan_tickets(
            &self.config.profiles,
            self.config.backend,
            scanner_config.as_ref(),
        );

        let mut last_message_numbers = HashMap::new();
        last_message_numbers.insert(
            app_sequence.sequence_id.clone(),
            app_sequence.message_number,
        );

        let device = Device {
            device_id: device_id.to_string(),
            device_type: device_type.to_string(),
            mex_address,
            scan_service_address: metadata.scan_service_address,
            model_name: metadata.model_name,
            serial_number: metadata.serial_number,
            instance_id: app_sequence.instance_id,
            last_message_numbers,
            metadata_version,
            subscriptions,
            scanner_config,
            scan_tickets,
            scan_destinations: self.scan_destinations.clone(),
        };

        info!(
            device_id = %device.device_id,
            model = %device.model_name,
            scan_service = %device.scan_service_address,
            "Device added"
        );
        self.repository.add(device);
        Ok(())
    }

    async fn update_device(
        &self,
        mut device: Device,
        mex_addresses: &[String],
        app_sequence: &AppSequence,
        metadata_version: u32,
    ) -> Result<()> {
        if is_stale_app_sequence(&device, app_sequence) {
            debug!(
                device_id = %device.device_id,
                current_instance = device.instance_id,
                incoming_instance = app_sequence.instance_id,
                incoming_msg_num = app_sequence.message_number,
                "Ignoring stale discovery signal"
            );
            return Ok(());
        }

        self.removal_tracker.cancel(&device.device_id);

        let same_instance = app_sequence.instance_id == device.instance_id;
        if same_instance && metadata_version < device.metadata_version {
            debug!(
                device_id = %device.device_id,
                current_version = device.metadata_version,
                incoming_version = metadata_version,
                "Ignoring discovery signal with lower MetadataVersion"
            );
            return Ok(());
        }

        let current_mex_still_listed = mex_addresses.iter().any(|a| a == &device.mex_address);
        if same_instance
            && metadata_version == device.metadata_version
            && current_mex_still_listed
            && !device.subscriptions.is_empty()
        {
            record_app_sequence(&mut device, app_sequence);
            self.repository.update(device);
            debug!(
                instance_id = app_sequence.instance_id,
                metadata_version,
                "Device metadata unchanged; skipping refresh and resubscribe"
            );
            return Ok(());
        }

        info!(
            device_id = %device.device_id,
            old_instance = device.instance_id,
            new_instance = app_sequence.instance_id,
            old_version = device.metadata_version,
            new_version = metadata_version,
            "Updating device metadata"
        );

        let (mex_address, updated_metadata) = self
            .fetch_metadata_from_any(&device.device_id, mex_addresses)
            .await?;

        let scanner_config = self
            .fetch_scanner_configuration(&device.device_id, &updated_metadata.scan_service_address)
            .await;

        let mut new_subscriptions = device.subscriptions.clone();

        for (event_type, old_sub) in &device.subscriptions {
            match self
                .scanner
                .subscribe(
                    &updated_metadata.scan_service_address,
                    *event_type,
                    &self.scan_destinations,
                )
                .await
            {
                Ok(new_sub) => {
                    debug!(
                        subscription_id = %new_sub.identifier,
                        device_id = %device.device_id,
                        "Resubscribed device"
                    );
                    new_subscriptions.insert(*event_type, new_sub);
                    try_unsubscribe(self.scanner.as_ref(), &device.device_id, old_sub).await;
                }
                Err(err) => {
                    error!(
                        subscription_id = %old_sub.identifier,
                        device_id = %device.device_id,
                        error = %err,
                        "Failed to resubscribe device"
                    );
                }
            }
        }

        record_app_sequence(&mut device, app_sequence);
        device.mex_address = mex_address;
        device.model_name = updated_metadata.model_name;
        device.serial_number = updated_metadata.serial_number;
        device.scan_service_address = updated_metadata.scan_service_address;
        device.metadata_version = metadata_version;
        device.subscriptions = new_subscriptions;
        device.scan_tickets = build_scan_tickets(
            &self.config.profiles,
            self.config.backend,
            scanner_config.as_ref(),
        );
        device.scanner_config = scanner_config;

        self.repository.update(device);
        Ok(())
    }

    pub async fn shutdown(&self, timeout: Duration) {
        self.removal_tracker.cancel_all();
        let devices = self.repository.list();

        let mut tasks = JoinSet::new();
        for device in devices {
            let repo = Arc::clone(&self.repository);
            let scanner = Arc::clone(&self.scanner);
            tasks.spawn(async move {
                perform_device_removal(repo.as_ref(), scanner.as_ref(), device).await;
            });
        }

        if tokio::time::timeout(timeout, async move {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            warn!("Shutdown timeout reached before all devices were unsubscribed");
        }
    }
}

#[async_trait]
impl DeviceHandler for DeviceManager {
    async fn add_device(
        &self,
        device_id: String,
        mex_addresses: Vec<String>,
        device_type: String,
        app_sequence: AppSequence,
        metadata_version: u32,
    ) -> Result<()> {
        let primary_mex = mex_addresses.first().map(String::as_str).unwrap_or("");
        info!(
            %device_id,
            mex_address = %primary_mex,
            instance_id = app_sequence.instance_id,
            message_number = app_sequence.message_number,
            metadata_version,
            "Device discovery signal"
        );

        const MAX_RETRIES: usize = 3;
        for attempt in 0..MAX_RETRIES {
            match self
                .add_or_update_device(
                    &device_id,
                    &mex_addresses,
                    &device_type,
                    &app_sequence,
                    metadata_version,
                )
                .await
            {
                Ok(()) => return Ok(()),
                Err(err) if attempt + 1 < MAX_RETRIES => {
                    warn!(
                        attempt = attempt + 1,
                        delay_ms = self.retry_delay.as_millis() as u64,
                        error = %err,
                        "Error while adding device, retrying..."
                    );
                    tokio::time::sleep(self.retry_delay).await;
                }
                Err(err) => return Err(err),
            }
        }

        Ok(())
    }

    async fn remove_device(&self, device_id: String, app_sequence: AppSequence) -> Result<()> {
        let lock = self.device_lock(&device_id);
        let _guard = lock.lock().await;

        let Some(mut device) = self.repository.get_by_id(&device_id) else {
            return Ok(());
        };

        if is_stale_app_sequence(&device, &app_sequence) {
            debug!(
                %device_id,
                current_instance = device.instance_id,
                bye_instance = app_sequence.instance_id,
                bye_msg_num = app_sequence.message_number,
                "Ignoring stale Bye"
            );
            return Ok(());
        }

        record_app_sequence(&mut device, &app_sequence);
        self.repository.update(device);

        let repo = Arc::clone(&self.repository);
        let scanner = Arc::clone(&self.scanner);
        let lock_for_removal = Arc::clone(&lock);
        let target_id = device_id.clone();
        self.removal_tracker.schedule(device_id, move || async move {
            let _guard = lock_for_removal.lock().await;
            if let Some(current) = repo.get_by_id(&target_id) {
                perform_device_removal(repo.as_ref(), scanner.as_ref(), current).await;
            }
        });

        Ok(())
    }
}

#[async_trait]
impl SubscriptionEndHandler for DeviceManager {
    async fn handle_subscription_end(
        &self,
        device_address: Option<String>,
        client_subscription_id: Option<String>,
        subscription_id: Option<String>,
        status: Option<String>,
        reason: Option<String>,
    ) {
        let target_device = client_subscription_id
            .as_deref()
            .and_then(|cid| self.repository.get_by_client_subscription_id(cid))
            .or_else(|| {
                subscription_id.as_deref().and_then(|sub_id| {
                    self.repository
                        .list()
                        .into_iter()
                        .find(|d| d.subscriptions.values().any(|s| s.identifier == sub_id))
                })
            })
            .or_else(|| {
                device_address
                    .as_deref()
                    .and_then(|addr| self.repository.get_by_host_address(addr))
            });

        let Some(found) = target_device else {
            warn!(
                ?device_address,
                ?client_subscription_id,
                ?subscription_id,
                ?status,
                ?reason,
                "Received SubscriptionEnd for unknown device/subscription"
            );
            return;
        };

        let lock = self.device_lock(&found.device_id);
        let _guard = lock.lock().await;

        let Some(mut device) = self.repository.get_by_id(&found.device_id) else {
            return;
        };

        warn!(
            device_id = %device.device_id,
            ?client_subscription_id,
            ?subscription_id,
            ?status,
            ?reason,
            "Received WS-Eventing SubscriptionEnd"
        );

        let affected_events: Vec<SubscriptionEventType> = if let Some(cid) =
            client_subscription_id.as_deref()
        {
            device
                .subscriptions
                .iter()
                .filter(|(_, sub)| sub.client_identifier == cid)
                .map(|(et, _)| *et)
                .collect()
        } else if let Some(sub_id) = subscription_id.as_deref() {
            device
                .subscriptions
                .iter()
                .filter(|(_, sub)| sub.identifier == sub_id)
                .map(|(et, _)| *et)
                .collect()
        } else {
            device.subscriptions.keys().copied().collect()
        };

        if affected_events.is_empty() {
            return;
        }

        if status.as_deref() == Some(eventing::STATUS_SOURCE_SHUTTING_DOWN) {
            for et in &affected_events {
                device.subscriptions.remove(et);
            }
            if device.subscriptions.is_empty() {
                self.removal_tracker.cancel(&device.device_id);
                self.repository.remove_by_id(&device.device_id);
                info!(
                    device_id = %device.device_id,
                    "Removed device after SubscriptionEnd (SourceShuttingDown)"
                );
            } else {
                self.repository.update(device);
            }
            return;
        }

        for et in affected_events {
            match self
                .scanner
                .subscribe(&device.scan_service_address, et, &self.scan_destinations)
                .await
            {
                Ok(new_sub) => {
                    info!(
                        device_id = %device.device_id,
                        subscription_id = %new_sub.identifier,
                        "Re-established subscription after SubscriptionEnd"
                    );
                    device.subscriptions.insert(et, new_sub);
                }
                Err(err) => {
                    warn!(
                        device_id = %device.device_id,
                        error = %err,
                        "Failed to resubscribe after SubscriptionEnd; dropping subscription"
                    );
                    device.subscriptions.remove(&et);
                }
            }
        }

        if device.subscriptions.is_empty() {
            self.removal_tracker.cancel(&device.device_id);
            self.repository.remove_by_id(&device.device_id);
            info!(
                device_id = %device.device_id,
                "Removed device with no remaining subscriptions after SubscriptionEnd"
            );
        } else {
            self.repository.update(device);
        }
    }
}

fn build_scan_tickets(
    profiles: &[ScanProfile],
    default_backend: ScanBackend,
    scanner_config: Option<&ScannerConfiguration>,
) -> HashMap<String, ScanTicket> {
    let default_ticket = ScanTicket::default();

    profiles
        .iter()
        .map(|p| {
            // Only negotiate against WSD ScannerConfiguration for profiles that actually run via WSD;
            // SANE profiles keep their explicit resolution/format/mode untouched.
            let effective_backend = p.backend.unwrap_or(default_backend);
            let wsd_cfg = match effective_backend {
                ScanBackend::Wsd => scanner_config,
                ScanBackend::Sane => None,
            };

            let negotiated_quality = wsd_cfg
                .and_then(|c| c.compression_quality_range)
                .map(|(min, max)| default_ticket.quality.clamp(min, max))
                .unwrap_or(default_ticket.quality);
            let negotiated_auto_detect = wsd_cfg
                .and_then(|c| c.document_size_auto_detect_supported)
                .unwrap_or(default_ticket.size_auto_detect);
            let negotiated_content_type = wsd_cfg
                .map(|c| &c.content_types_supported)
                .filter(|list| !list.is_empty())
                .map(|list| {
                    list.iter()
                        .find(|ct| ct.eq_ignore_ascii_case(&default_ticket.content_type))
                        .or_else(|| list.iter().find(|ct| ct.eq_ignore_ascii_case("Auto")))
                        .unwrap_or(&list[0])
                        .clone()
                })
                .unwrap_or_else(|| default_ticket.content_type.clone());

            let format = match wsd_cfg {
                Some(cfg) => {
                    select_preferred_format(p.format.as_deref(), &cfg.formats_supported)
                }
                None => p
                    .format
                    .clone()
                    .unwrap_or_else(|| default_ticket.format.clone()),
            };
            let input_source = p.source.as_deref().map(InputSource::parse);
            let resolution = match wsd_cfg {
                Some(cfg) => {
                    let supported = cfg.resolutions_for_source(input_source.as_ref());
                    let snapped = snap_resolution(p.resolution, supported);
                    if snapped != p.resolution {
                        debug!(
                            profile = %p.name,
                            requested = p.resolution,
                            negotiated = snapped,
                            "Adjusted profile resolution to scanner-supported DPI"
                        );
                    }
                    snapped
                }
                None => p.resolution,
            };
            let content_type = match (&p.mode, wsd_cfg) {
                (Some(mode), None) if !mode.trim().is_empty() => mode.clone(),
                (Some(mode), Some(cfg))
                    if !mode.trim().is_empty()
                        && cfg
                            .content_types_supported
                            .iter()
                            .any(|ct| ct.eq_ignore_ascii_case(mode)) =>
                {
                    cfg.content_types_supported
                        .iter()
                        .find(|ct| ct.eq_ignore_ascii_case(mode))
                        .cloned()
                        .unwrap_or_else(|| negotiated_content_type.clone())
                }
                _ => negotiated_content_type,
            };
            (
                p.id.clone(),
                ScanTicket {
                    format,
                    quality: negotiated_quality,
                    input_source,
                    content_type,
                    size_auto_detect: negotiated_auto_detect,
                    resolution,
                    image_converter: p.converter.clone(),
                    ..ScanTicket::default()
                },
            )
        })
        .collect()
}

fn is_stale_app_sequence(device: &Device, incoming: &AppSequence) -> bool {
    if incoming.instance_id < device.instance_id {
        return true;
    }
    if incoming.instance_id == device.instance_id
        && let Some(&last_msg_num) = device.last_message_numbers.get(&incoming.sequence_id)
        && incoming.message_number <= last_msg_num
    {
        return true;
    }
    false
}

fn record_app_sequence(device: &mut Device, incoming: &AppSequence) {
    if incoming.instance_id > device.instance_id {
        device.instance_id = incoming.instance_id;
        device.last_message_numbers.clear();
    }
    device
        .last_message_numbers
        .insert(incoming.sequence_id.clone(), incoming.message_number);
}

async fn perform_device_removal(
    repository: &DeviceRepository,
    scanner: &dyn WsdDeviceClient,
    device: Device,
) {
    for sub in device.subscriptions.values() {
        try_unsubscribe(scanner, &device.device_id, sub).await;
    }

    repository.remove_by_id(&device.device_id);
    info!(device_id = %device.device_id, "Device removed");
}

async fn try_unsubscribe(
    scanner: &dyn WsdDeviceClient,
    device_id: &str,
    subscription: &Subscription,
) {
    if let Err(err) = scanner.unsubscribe(subscription).await {
        warn!(
            subscription_id = %subscription.identifier,
            %device_id,
            error = %err,
            "Failed to unsubscribe"
        );
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::host::test_support::{FakeScanner, sample_config};

    fn seq(instance_id: u32, message_number: u32) -> AppSequence {
        AppSequence {
            instance_id,
            sequence_id: None,
            message_number,
        }
    }

    #[tokio::test]
    async fn add_update_stale_remove_and_shutdown() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path().to_string_lossy().into_owned());
        let repo = Arc::new(DeviceRepository::new());
        let tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(40)));
        let fake = Arc::new(FakeScanner::new());
        let manager = DeviceManager::new(
            Arc::new(cfg),
            Arc::clone(&repo),
            Arc::clone(&tracker),
            fake.clone(),
        )
        .with_retry_delay(Duration::from_millis(10));

        // Initial add
        manager
            .add_device(
                "dev-1".to_string(),
                vec!["http://192.168.1.50/mex".to_string()],
                "ScanDeviceType".to_string(),
                seq(10, 1),
                1,
            )
            .await
            .unwrap();
        assert_eq!(repo.get_by_id("dev-1").unwrap().metadata_version, 1);

        // Same instance_id + same metadata_version + same mex_address -> skip resubscribe!
        manager
            .add_device(
                "dev-1".to_string(),
                vec!["http://192.168.1.50/mex".to_string()],
                "ScanDeviceType".to_string(),
                seq(10, 2),
                1,
            )
            .await
            .unwrap();
        assert_eq!(
            repo.get_by_id("dev-1").unwrap().subscriptions
                [&SubscriptionEventType::ScanAvailableEvent]
                .identifier,
            "sub-1"
        );
        assert!(fake.unsubscribed.lock().unwrap().is_empty());

        // Stale message_number (<= 2) with higher metadata_version -> ignored!
        manager
            .add_device(
                "dev-1".to_string(),
                vec!["http://192.168.1.50/mex".to_string()],
                "ScanDeviceType".to_string(),
                seq(10, 2),
                99,
            )
            .await
            .unwrap();
        assert_eq!(repo.get_by_id("dev-1").unwrap().metadata_version, 1);

        // Newer message_number + higher metadata_version -> refresh & resubscribe
        manager
            .add_device(
                "dev-1".to_string(),
                vec!["http://192.168.1.50/mex".to_string()],
                "ScanDeviceType".to_string(),
                seq(10, 3),
                2,
            )
            .await
            .unwrap();
        let dev = repo.get_by_id("dev-1").unwrap();
        assert_eq!(dev.metadata_version, 2);
        assert_eq!(
            dev.subscriptions[&SubscriptionEventType::ScanAvailableEvent].identifier,
            "sub-2"
        );
        assert!(
            fake.unsubscribed
                .lock()
                .unwrap()
                .iter()
                .any(|(_, id)| id == "sub-1")
        );

        // Device reboot (higher instance_id) with same metadata_version -> refresh & resubscribe
        manager
            .add_device(
                "dev-1".to_string(),
                vec!["http://192.168.1.50/mex".to_string()],
                "ScanDeviceType".to_string(),
                seq(11, 1),
                2,
            )
            .await
            .unwrap();
        assert_eq!(
            repo.get_by_id("dev-1").unwrap().subscriptions
                [&SubscriptionEventType::ScanAvailableEvent]
                .identifier,
            "sub-3"
        );

        // Stale instance_id -> ignored
        manager
            .add_device(
                "dev-1".to_string(),
                vec!["http://192.168.1.50/mex".to_string()],
                "ScanDeviceType".to_string(),
                seq(5, 99),
                99,
            )
            .await
            .unwrap();
        assert_eq!(repo.get_by_id("dev-1").unwrap().metadata_version, 2);

        // Stale Bye (lower instance_id or <= message_number) -> ignored
        manager.remove_device("dev-1".to_string(), seq(5, 10)).await.unwrap();
        manager.remove_device("dev-1".to_string(), seq(11, 1)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(repo.get_by_id("dev-1").is_some());

        // Shutdown cleans up remaining device
        manager.shutdown(Duration::from_secs(2)).await;
        assert!(repo.list().is_empty());
        assert!(
            fake.unsubscribed
                .lock()
                .unwrap()
                .iter()
                .any(|(_, id)| id == "sub-3")
        );
    }

    #[tokio::test]
    async fn subscription_end_resubscribes_or_removes_on_shutdown() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path().to_string_lossy().into_owned());
        let repo = Arc::new(DeviceRepository::new());
        let tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(40)));
        let fake = Arc::new(FakeScanner::new());
        let manager = DeviceManager::new(
            Arc::new(cfg),
            Arc::clone(&repo),
            Arc::clone(&tracker),
            fake.clone(),
        );

        manager
            .add_device(
                "dev-1".to_string(),
                vec!["http://192.168.1.50/mex".to_string()],
                "ScanDeviceType".to_string(),
                seq(10, 1),
                1,
            )
            .await
            .unwrap();
        assert_eq!(
            repo.get_by_id("dev-1").unwrap().subscriptions
                [&SubscriptionEventType::ScanAvailableEvent]
                .identifier,
            "sub-1"
        );

        // SourceCanceling -> resubscribe without calling unsubscribe on the dead subscription
        manager
            .handle_subscription_end(
                Some("192.168.1.50".to_string()),
                Some("client-sub-1".to_string()),
                Some("sub-1".to_string()),
                Some(eventing::STATUS_SOURCE_CANCELING.to_string()),
                Some("Canceled".to_string()),
            )
            .await;
        assert_eq!(
            repo.get_by_id("dev-1").unwrap().subscriptions
                [&SubscriptionEventType::ScanAvailableEvent]
                .identifier,
            "sub-2"
        );
        assert!(fake.unsubscribed.lock().unwrap().is_empty());

        // SourceShuttingDown -> match purely by client_subscription_id (even with unknown peer IP)
        manager
            .handle_subscription_end(
                None,
                Some("client-sub-2".to_string()),
                None,
                Some(eventing::STATUS_SOURCE_SHUTTING_DOWN.to_string()),
                None,
            )
            .await;
        assert!(repo.get_by_id("dev-1").is_none());
        assert!(fake.unsubscribed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn negotiates_scan_tickets_from_scanner_configuration() {
        let dir = tempdir().unwrap();
        let mut cfg = sample_config(dir.path().to_string_lossy().into_owned());
        cfg.backend = ScanBackend::Sane;
        cfg.profiles[0].resolution = 600;
        cfg.profiles[0].backend = Some(ScanBackend::Wsd);
        cfg.profiles.push(ScanProfile {
            id: "profile-sane".to_string(),
            name: "Sane 600".to_string(),
            resolution: 600,
            source: None,
            mode: Some("Color".to_string()),
            format: None,
            converter: None,
            backend: None, // inherits global ScanBackend::Sane
        });
        let repo = Arc::new(DeviceRepository::new());
        let tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(40)));
        let fake = Arc::new(FakeScanner::new());
        *fake.scanner_config.lock().unwrap() = Some(ScannerConfiguration {
            formats_supported: vec!["exif".to_string()],
            compression_quality_range: Some((50, 50)),
            content_types_supported: vec!["Text".to_string(), "Photo".to_string()],
            document_size_auto_detect_supported: Some(false),
            platen_resolutions: vec![150, 300],
            adf_resolutions: vec![150, 300],
        });
        let manager = DeviceManager::new(
            Arc::new(cfg),
            Arc::clone(&repo),
            Arc::clone(&tracker),
            fake.clone(),
        );

        manager
            .add_device(
                "dev-1".to_string(),
                vec!["http://192.168.1.50/mex".to_string()],
                "ScanDeviceType".to_string(),
                seq(1, 1),
                1,
            )
            .await
            .unwrap();

        let dev = repo.get_by_id("dev-1").unwrap();
        let wsd_ticket = &dev.scan_tickets["profile-1"];
        assert_eq!(wsd_ticket.format, "exif");
        assert_eq!(wsd_ticket.quality, 50);
        assert_eq!(wsd_ticket.content_type, "Photo");
        assert!(!wsd_ticket.size_auto_detect);
        assert_eq!(wsd_ticket.resolution, 300);

        // SANE profile must NOT be clamped/rewritten by WSD ScannerConfiguration
        let sane_ticket = &dev.scan_tickets["profile-sane"];
        assert_eq!(sane_ticket.format, "jfif");
        assert_eq!(sane_ticket.quality, 100);
        assert_eq!(sane_ticket.content_type, "Color");
        assert!(sane_ticket.size_auto_detect);
        assert_eq!(sane_ticket.resolution, 600);
    }

    #[test]
    fn device_locks_reuses_live_lock_and_prunes_released_entries() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path().to_string_lossy().into_owned());
        let manager = DeviceManager::new(
            Arc::new(cfg),
            Arc::new(DeviceRepository::new()),
            Arc::new(DeviceRemovalTracker::new(Duration::from_millis(40))),
            Arc::new(FakeScanner::new()),
        );

        let l1 = manager.device_lock("dev-a");
        let l1_again = manager.device_lock("dev-a");
        assert!(Arc::ptr_eq(&l1, &l1_again));
        drop(l1);
        drop(l1_again);

        let _l2 = manager.device_lock("dev-b");
        let map = manager.device_locks.lock().unwrap();
        assert!(!map.contains_key("dev-a"));
        assert!(map.contains_key("dev-b"));
    }
}
