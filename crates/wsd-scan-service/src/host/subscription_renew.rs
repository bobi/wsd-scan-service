use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::config::AppConfig;
use crate::host::Device;
use crate::host::repository::DeviceRepository;
use wsd_scan::SoapFaultError;
use wsd_scan::wsd::eventing;
use wsd_scan::{Subscription, SubscriptionEventType, WsdDeviceClient};

const MAX_MINUTES_BEFORE_REMOVAL: f64 = 3.0;

enum RenewOutcome {
    Renewed(DateTime<Utc>),
    Resubscribed(Subscription),
    Failed,
}

pub struct SubscriptionRenewService {
    config: Arc<AppConfig>,
    repository: Arc<DeviceRepository>,
    scanner: Arc<dyn WsdDeviceClient>,
    failure_starts: Mutex<HashMap<String, DateTime<Utc>>>,
}

impl SubscriptionRenewService {
    pub fn new(
        config: Arc<AppConfig>,
        repository: Arc<DeviceRepository>,
        scanner: Arc<dyn WsdDeviceClient>,
    ) -> Self {
        Self {
            config,
            repository,
            scanner,
            failure_starts: Mutex::new(HashMap::new()),
        }
    }

    pub async fn run(self: Arc<Self>, cancel: CancellationToken) {
        let interval = Duration::from_secs(self.config.renew_check_interval);
        loop {
            if cancel.is_cancelled() {
                break;
            }

            self.check_and_renew_once(&cancel).await;

            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(interval) => {}
            }
        }
    }

    pub async fn check_and_renew_once(&self, cancel: &CancellationToken) {
        let devices = self.repository.list();
        let now = Utc::now();
        let threshold = now + ChronoDuration::seconds(self.config.renew_threshold as i64);

        for device in devices {
            if cancel.is_cancelled() {
                break;
            }
            self.process_device(&device, now, threshold).await;
        }
    }

    async fn process_device(&self, device: &Device, now: DateTime<Utc>, threshold: DateTime<Utc>) {
        let mut updates: Vec<(SubscriptionEventType, RenewOutcome)> = Vec::new();

        for (&event_type, subscription) in &device.subscriptions {
            if subscription.expires >= threshold {
                continue;
            }

            match self.try_renew(device, event_type, subscription, now).await {
                RenewOutcome::Failed => {
                    if self.repository.get_by_id(&device.device_id).is_none() {
                        return;
                    }
                    continue;
                }
                outcome => updates.push((event_type, outcome)),
            }
        }

        if !updates.is_empty() {
            self.repository.update_atomic(&device.device_id, |current| {
                let mut updated = current.clone();
                for (event_type, outcome) in &updates {
                    match outcome {
                        RenewOutcome::Renewed(new_expires) => {
                            if let Some(sub) = updated.subscriptions.get_mut(event_type) {
                                sub.expires = *new_expires;
                            }
                        }
                        RenewOutcome::Resubscribed(new_sub) => {
                            updated.subscriptions.insert(*event_type, new_sub.clone());
                        }
                        RenewOutcome::Failed => {}
                    }
                }
                updated
            });
        }
    }

    async fn try_renew(
        &self,
        device: &Device,
        event_type: SubscriptionEventType,
        subscription: &Subscription,
        now: DateTime<Utc>,
    ) -> RenewOutcome {
        info!(
            subscription_id = %subscription.identifier,
            device_id = %device.device_id,
            expires = %subscription.expires,
            "Renewing subscription"
        );

        match self.scanner.renew_subscription(subscription).await {
            Ok(new_expires) => {
                self.record_success(&device.device_id);
                info!(
                    subscription_id = %subscription.identifier,
                    new_expires = %new_expires,
                    "Subscription renewed"
                );
                RenewOutcome::Renewed(new_expires)
            }
            Err(err) if is_permanent_renew_fault(&err) => {
                warn!(
                    subscription_id = %subscription.identifier,
                    device_id = %device.device_id,
                    error = %err,
                    "Permanent WS-Eventing renew fault; re-subscribing immediately"
                );
                match self
                    .scanner
                    .subscribe(
                        &device.scan_service_address,
                        event_type,
                        &device.scan_destinations,
                    )
                    .await
                {
                    Ok(new_sub) => {
                        self.record_success(&device.device_id);
                        info!(
                            device_id = %device.device_id,
                            subscription_id = %new_sub.identifier,
                            expires = %new_sub.expires,
                            "Re-established subscription after permanent renew fault"
                        );
                        RenewOutcome::Resubscribed(new_sub)
                    }
                    Err(sub_err) => {
                        self.handle_failure(device, subscription, &sub_err, now);
                        RenewOutcome::Failed
                    }
                }
            }
            Err(err) => {
                self.handle_failure(device, subscription, &err, now);
                RenewOutcome::Failed
            }
        }
    }

    fn record_success(&self, device_id: &str) {
        let mut guard = self.failure_starts.lock().expect("failure tracker poisoned");
        guard.remove(device_id);
    }

    fn handle_failure(
        &self,
        device: &Device,
        subscription: &Subscription,
        err: &anyhow::Error,
        now: DateTime<Utc>,
    ) {
        let (first_failure, minutes_failed) = {
            let mut guard = self.failure_starts.lock().expect("failure tracker poisoned");
            let first = *guard.entry(device.device_id.clone()).or_insert(now);
            let mins = (now - first).num_milliseconds() as f64 / 60_000.0;
            (first, mins)
        };

        error!(
            subscription_id = %subscription.identifier,
            device_id = %device.device_id,
            %first_failure,
            minutes_failed = format_args!("{minutes_failed:.1}"),
            error = %err,
            "Failed to renew subscription"
        );

        if minutes_failed >= MAX_MINUTES_BEFORE_REMOVAL {
            warn!(
                device_id = %device.device_id,
                max_minutes = MAX_MINUTES_BEFORE_REMOVAL,
                "Device could not be resubscribed; removing from DeviceRepository"
            );
            self.repository.remove_by_id(&device.device_id);
            self.record_success(&device.device_id);
        }
    }
}

fn is_permanent_renew_fault(err: &anyhow::Error) -> bool {
    let Some(fault) = err.downcast_ref::<SoapFaultError>() else {
        return false;
    };

    matches!(
        fault.subcode_local(),
        Some(
            eventing::fault::UNABLE_TO_RENEW
                | eventing::fault::INVALID_MESSAGE
                | eventing::fault::INVALID_MESSAGE_INFORMATION_HEADER
                | eventing::fault::DESTINATION_UNREACHABLE
        )
    )
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::host::test_support::{FakeScanner, sample_config, sample_device};

    #[tokio::test]
    async fn renews_expiring_and_skips_fresh() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path().to_string_lossy().into_owned());
        let repo = Arc::new(DeviceRepository::new());
        let fake = Arc::new(FakeScanner::new());

        let mut expiring = sample_device("expiring", "http://192.168.1.50/mex");
        expiring.subscriptions.insert(
            SubscriptionEventType::ScanAvailableEvent,
            Subscription {
                identifier: "sub-expiring".to_string(),
                client_identifier: "client-expiring".to_string(),
                manager_address: "http://192.168.1.50:80/wsd/scan".to_string(),
                reference_headers_xml: String::new(),
                expires: Utc::now() + ChronoDuration::seconds(10),
                destination_tokens: HashMap::new(),
            },
        );
        let mut fresh = sample_device("fresh", "http://192.168.1.51/mex");
        fresh.subscriptions.insert(
            SubscriptionEventType::ScanAvailableEvent,
            Subscription {
                identifier: "sub-fresh".to_string(),
                client_identifier: "client-fresh".to_string(),
                manager_address: "http://192.168.1.51:80/wsd/scan".to_string(),
                reference_headers_xml: String::new(),
                expires: Utc::now() + ChronoDuration::minutes(30),
                destination_tokens: HashMap::new(),
            },
        );
        repo.add(expiring);
        repo.add(fresh);

        let renew_svc =
            SubscriptionRenewService::new(Arc::new(cfg), Arc::clone(&repo), fake.clone());
        renew_svc.check_and_renew_once(&CancellationToken::new()).await;

        assert_eq!(*fake.renewed.lock().unwrap(), vec!["sub-expiring".to_string()]);
        assert!(
            repo.get_by_id("expiring").unwrap().subscriptions
                [&SubscriptionEventType::ScanAvailableEvent]
                .expires
                > Utc::now() + ChronoDuration::minutes(5)
        );
    }

    #[tokio::test]
    async fn resubscribes_immediately_on_unable_to_renew_fault() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path().to_string_lossy().into_owned());
        let repo = Arc::new(DeviceRepository::new());
        let fake = Arc::new(FakeScanner::new());
        *fake.renew_fault_subcode.lock().unwrap() = Some(eventing::fault::UNABLE_TO_RENEW.to_string());

        let mut dev = sample_device("rebooted", "http://192.168.1.50/mex");
        dev.subscriptions.insert(
            SubscriptionEventType::ScanAvailableEvent,
            Subscription {
                identifier: "sub-dead".to_string(),
                client_identifier: "client-dead".to_string(),
                manager_address: "http://192.168.1.50:80/wsd/scan".to_string(),
                reference_headers_xml: String::new(),
                expires: Utc::now() + ChronoDuration::seconds(5),
                destination_tokens: HashMap::new(),
            },
        );
        repo.add(dev);

        let renew_svc =
            SubscriptionRenewService::new(Arc::new(cfg), Arc::clone(&repo), fake.clone());
        renew_svc.check_and_renew_once(&CancellationToken::new()).await;

        let updated = repo.get_by_id("rebooted").unwrap();
        assert_eq!(
            updated.subscriptions[&SubscriptionEventType::ScanAvailableEvent].identifier,
            "sub-1"
        );
    }
}
