use std::collections::HashMap;
use std::sync::RwLock;

use sane_scan::extract_device_address;
use wsd_scan::{
    ScanDestination, ScanTicket, ScannerConfiguration, Subscription, SubscriptionEventType,
};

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

#[derive(Default)]
struct Inner {
    by_id: HashMap<String, Device>,
    id_by_address: HashMap<String, String>,
}

#[derive(Default)]
pub struct DeviceRepository {
    inner: RwLock<Inner>,
}

impl DeviceRepository {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, device: Device) {
        let mut guard = self.inner.write().expect("device repo lock poisoned");
        do_update(&mut guard, device);
    }

    pub fn update(&self, device: Device) {
        let mut guard = self.inner.write().expect("device repo lock poisoned");
        do_update(&mut guard, device);
    }

    pub fn update_atomic(&self, device_id: &str, f: impl FnOnce(&Device) -> Device) {
        let mut guard = self.inner.write().expect("device repo lock poisoned");
        if let Some(existing) = guard.by_id.get(device_id) {
            let updated = f(existing);
            do_update(&mut guard, updated);
        }
    }

    pub fn get_by_id(&self, device_id: &str) -> Option<Device> {
        let guard = self.inner.read().expect("device repo lock poisoned");
        guard.by_id.get(device_id).cloned()
    }

    pub fn get_by_host_address(&self, address: &str) -> Option<Device> {
        let key = extract_device_address(address);
        let guard = self.inner.read().expect("device repo lock poisoned");
        let id = guard.id_by_address.get(&key)?;
        guard.by_id.get(id).cloned()
    }

    pub fn get_by_client_subscription_id(&self, client_sub_id: &str) -> Option<Device> {
        let guard = self.inner.read().expect("device repo lock poisoned");
        guard
            .by_id
            .values()
            .find(|d| {
                d.subscriptions
                    .values()
                    .any(|s| !s.client_identifier.is_empty() && s.client_identifier == client_sub_id)
            })
            .cloned()
    }

    pub fn remove_by_id(&self, device_id: &str) -> Option<Device> {
        let mut guard = self.inner.write().expect("device repo lock poisoned");
        let removed = guard.by_id.remove(device_id)?;
        let addr = extract_device_address(&removed.mex_address);
        if guard.id_by_address.get(&addr).is_some_and(|id| id == device_id) {
            guard.id_by_address.remove(&addr);
        }
        Some(removed)
    }

    pub fn remove_by_address(&self, address: &str) -> Option<Device> {
        let key = extract_device_address(address);
        let mut guard = self.inner.write().expect("device repo lock poisoned");
        let device_id = guard.id_by_address.remove(&key)?;
        guard.by_id.remove(&device_id)
    }

    pub fn list(&self) -> Vec<Device> {
        let guard = self.inner.read().expect("device repo lock poisoned");
        guard.by_id.values().cloned().collect()
    }
}

fn do_update(guard: &mut Inner, device: Device) {
    let old_addr = guard
        .by_id
        .get(&device.device_id)
        .map(|old| extract_device_address(&old.mex_address));

    let new_addr = extract_device_address(&device.mex_address);
    if let Some(old_addr) = old_addr
        && old_addr != new_addr
        && guard
            .id_by_address
            .get(&old_addr)
            .is_some_and(|id| id == &device.device_id)
    {
        guard.id_by_address.remove(&old_addr);
    }

    guard
        .id_by_address
        .insert(new_addr, device.device_id.clone());
    guard.by_id.insert(device.device_id.clone(), device);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::test_support::sample_device;

    #[test]
    fn dual_index_and_ip_change_eviction() {
        let repo = DeviceRepository::new();
        let dev = sample_device("dev-1", "http://192.168.1.10:80/wsd/mex");
        repo.add(dev.clone());

        assert_eq!(repo.get_by_id("dev-1").unwrap().device_id, "dev-1");
        assert_eq!(
            repo.get_by_host_address("192.168.1.10").unwrap().device_id,
            "dev-1"
        );

        let moved = Device {
            mex_address: "http://192.168.1.20:80/wsd/mex".to_string(),
            metadata_version: 2,
            ..dev
        };
        repo.update(moved);

        assert!(repo.get_by_host_address("192.168.1.10").is_none());
        assert_eq!(
            repo.get_by_host_address("192.168.1.20")
                .unwrap()
                .metadata_version,
            2
        );

        repo.update_atomic("dev-1", |d| Device {
            metadata_version: 99,
            ..d.clone()
        });
        assert_eq!(repo.get_by_id("dev-1").unwrap().metadata_version, 99);

        assert!(repo.remove_by_address("192.168.1.20").is_some());
        assert!(repo.get_by_id("dev-1").is_none());
        assert!(repo.list().is_empty());

        // IPv6 URLs must be indexed and matched consistently without brackets
        let dev_v6 = sample_device("dev-v6", "http://[2001:0db8::10]:80/wsd/mex");
        repo.add(dev_v6);
        assert_eq!(
            repo.get_by_host_address("2001:db8::10").unwrap().device_id,
            "dev-v6"
        );
        assert_eq!(
            repo.get_by_host_address("[2001:0db8::10]")
                .unwrap()
                .device_id,
            "dev-v6"
        );
        assert!(repo.remove_by_address("2001:db8::10").is_some());
        assert!(repo.list().is_empty());
    }
}
