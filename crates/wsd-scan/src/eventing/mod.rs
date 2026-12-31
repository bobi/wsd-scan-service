mod epr;
mod expires;

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::time::Duration;

use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use tracing::warn;
use uuid::Uuid;

use crate::soap::client::SoapHttpClient;
use crate::soap::{body_element, child_text, create_request, find_child, xml_escape};
use crate::types::{ScanDestination, Subscription, SubscriptionEventType};
use crate::wsd::{devprof, eventing, scan, wsa};

use epr::{extract_wse_identifier, serialize_epr_reference_headers};
use expires::{format_iso8601_seconds, parse_ws_expires};

/// Configuration for WS-Eventing subscriptions (`NotifyTo`/`EndTo` callback URL and lease TTL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventingConfig {
    pub callback_url: String,
    pub subscription_ttl: Duration,
}

impl EventingConfig {
    pub fn new(callback_url: impl Into<String>, subscription_ttl: Duration) -> Self {
        Self {
            callback_url: callback_url.into(),
            subscription_ttl,
        }
    }

    pub fn from_host_port_path(
        host: &str,
        port: u16,
        path: &str,
        subscription_ttl: Duration,
    ) -> Self {
        Self {
            callback_url: format_http_endpoint(host, port, path),
            subscription_ttl,
        }
    }
}

#[derive(Clone)]
pub struct WsEventingClient {
    soap: SoapHttpClient,
    config: EventingConfig,
}

impl WsEventingClient {
    pub fn new(soap: SoapHttpClient, config: EventingConfig) -> Self {
        Self { soap, config }
    }

    pub async fn subscribe(
        &self,
        scan_service_address: &str,
        event_type: SubscriptionEventType,
        destinations: &[ScanDestination],
    ) -> Result<Subscription> {
        if event_type == SubscriptionEventType::ScanAvailableEvent && destinations.is_empty() {
            bail!("ScanAvailableEvent subscription requires at least one scan destination");
        }

        let client_identifier = format!("urn:uuid:{}", Uuid::new_v4());
        let request = self.build_subscribe_request(
            scan_service_address,
            event_type,
            &client_identifier,
            destinations,
        );

        let sent_at = Utc::now();
        self.soap
            .send_and_parse(
                scan_service_address,
                eventing::ACTION_SUBSCRIBE,
                &request,
                None,
                false,
                |doc, _| {
                    let body = body_element(doc)?;
                    let sub_resp = find_child(body, eventing::NS, "SubscribeResponse")
                        .ok_or_else(|| anyhow::anyhow!("Missing SubscribeResponse element"))?;

                    let manager = find_child(sub_resp, eventing::NS, "SubscriptionManager")
                        .ok_or_else(|| {
                            anyhow::anyhow!("SubscribeResponse is missing SubscriptionManager")
                        })?;

                    let manager_address = match child_text(manager, wsa::NS, "Address") {
                        Some(addr)
                            if url::Url::parse(&addr).is_ok_and(|u| {
                                matches!(u.scheme(), "http" | "https") && u.has_host()
                            }) =>
                        {
                            addr
                        }
                        Some(invalid) => {
                            warn!(
                                address = %invalid,
                                fallback = %scan_service_address,
                                "SubscribeResponse SubscriptionManager Address is not a valid HTTP(S) URL; falling back to scan service address"
                            );
                            scan_service_address.to_string()
                        }
                        None => scan_service_address.to_string(),
                    };

                    let reference_headers_xml = serialize_epr_reference_headers(manager);
                    let identifier = extract_wse_identifier(manager)
                        .unwrap_or_else(|| manager_address.clone());

                    let expires = match child_text(sub_resp, eventing::NS, "Expires") {
                        Some(raw) => parse_ws_expires(&raw, sent_at)?,
                        None => DateTime::<Utc>::MAX_UTC,
                    };

                    let mut destination_tokens = HashMap::new();
                    if let Some(dest_responses) =
                        find_child(sub_resp, scan::NS, "DestinationResponses")
                    {
                        for dest in dest_responses.children().filter(|n| {
                            n.is_element()
                                && n.tag_name().name() == "DestinationResponse"
                                && n.tag_name().namespace() == Some(scan::NS)
                        }) {
                            if let (Some(ctx), Some(tok)) = (
                                child_text(dest, scan::NS, "ClientContext"),
                                child_text(dest, scan::NS, "DestinationToken"),
                            ) {
                                destination_tokens.insert(ctx, tok);
                            }
                        }
                    }

                    if event_type == SubscriptionEventType::ScanAvailableEvent {
                        if destination_tokens.is_empty() {
                            bail!(
                                "SubscribeResponse is missing DestinationResponses for ScanAvailableEvent"
                            );
                        }
                        for dest in destinations {
                            if !destination_tokens.contains_key(&dest.id) {
                                warn!(
                                    client_context = %dest.id,
                                    display_name = %dest.display_name,
                                    "SubscribeResponse omitted DestinationToken for registered scan profile"
                                );
                            }
                        }
                    }

                    Ok(Subscription {
                        identifier,
                        client_identifier,
                        manager_address,
                        reference_headers_xml,
                        expires,
                        destination_tokens,
                    })
                },
            )
            .await
    }

    pub async fn renew(&self, subscription: &Subscription) -> Result<DateTime<Utc>> {
        let expires = format_iso8601_seconds(self.config.subscription_ttl.as_secs());
        let extra_headers = (!subscription.reference_headers_xml.is_empty())
            .then_some(subscription.reference_headers_xml.as_str());
        let body = format!("<wse:Renew><wse:Expires>{expires}</wse:Expires></wse:Renew>");
        let request = create_request(
            eventing::ACTION_RENEW,
            &subscription.manager_address,
            Some(&body),
            extra_headers,
            &[("wse", eventing::NS)],
        );

        let sent_at = Utc::now();
        self.soap
            .send_and_parse(
                &subscription.manager_address,
                eventing::ACTION_RENEW,
                &request,
                None,
                false,
                |doc, _| {
                    let resp_body = body_element(doc)?;
                    let expires_text = find_child(resp_body, eventing::NS, "RenewResponse")
                        .and_then(|r| child_text(r, eventing::NS, "Expires"));

                    match expires_text {
                        Some(raw) => parse_ws_expires(&raw, sent_at),
                        None => Ok(DateTime::<Utc>::MAX_UTC),
                    }
                },
            )
            .await
    }

    pub async fn unsubscribe(&self, subscription: &Subscription) -> Result<()> {
        let extra_headers = (!subscription.reference_headers_xml.is_empty())
            .then_some(subscription.reference_headers_xml.as_str());
        let request = create_request(
            eventing::ACTION_UNSUBSCRIBE,
            &subscription.manager_address,
            Some("<wse:Unsubscribe />"),
            extra_headers,
            &[("wse", eventing::NS)],
        );

        self.soap
            .send(
                &subscription.manager_address,
                eventing::ACTION_UNSUBSCRIBE,
                &request,
                None,
                true,
            )
            .await?;
        Ok(())
    }

    fn build_subscribe_request(
        &self,
        scan_service_address: &str,
        event_type: SubscriptionEventType,
        client_sub_id: &str,
        destinations: &[ScanDestination],
    ) -> String {
        let event_action = event_type_to_action(event_type);
        let expires = format_iso8601_seconds(self.config.subscription_ttl.as_secs());

        let include_destinations =
            event_type == SubscriptionEventType::ScanAvailableEvent && !destinations.is_empty();
        let mut dests_xml = String::new();
        if include_destinations {
            dests_xml.push_str("<wscn:ScanDestinations>");
            for dest in destinations {
                dests_xml.push_str(&format!(
                    "<wscn:ScanDestination><wscn:ClientDisplayName>{}</wscn:ClientDisplayName><wscn:ClientContext>{}</wscn:ClientContext></wscn:ScanDestination>",
                    xml_escape(&dest.display_name),
                    xml_escape(&dest.id),
                ));
            }
            dests_xml.push_str("</wscn:ScanDestinations>");
        }

        let ep_escaped = xml_escape(&self.config.callback_url);
        let client_sub_id_escaped = xml_escape(client_sub_id);
        let body = format!(
            r#"<wse:Subscribe><wse:EndTo><a:Address>{ep_escaped}</a:Address><a:ReferenceParameters><wse:Identifier>{client_sub_id_escaped}</wse:Identifier></a:ReferenceParameters></wse:EndTo><wse:Delivery Mode="{push}"><wse:NotifyTo><a:Address>{ep_escaped}</a:Address><a:ReferenceParameters><wse:Identifier>{client_sub_id_escaped}</wse:Identifier></a:ReferenceParameters></wse:NotifyTo></wse:Delivery><wse:Expires>{expires}</wse:Expires><wse:Filter Dialect="{dialect}">{action}</wse:Filter>{dests_xml}</wse:Subscribe>"#,
            push = eventing::DELIVERY_PUSH,
            dialect = devprof::DIALECT_ACTION,
            action = xml_escape(event_action),
        );

        let extra_xmlns: &[(&str, &str)] = if include_destinations {
            &[("wse", eventing::NS), ("wscn", scan::NS)]
        } else {
            &[("wse", eventing::NS)]
        };

        create_request(
            eventing::ACTION_SUBSCRIBE,
            scan_service_address,
            Some(&body),
            None,
            extra_xmlns,
        )
    }
}

pub fn format_http_endpoint(host: &str, port: u16, path: &str) -> String {
    let bare = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    // Strip local zone ID (e.g. "%en0") when advertising a callback URI to a remote scanner.
    let no_zone = bare.split('%').next().unwrap_or(bare);
    if no_zone.parse::<Ipv6Addr>().is_ok() || no_zone.contains(':') {
        format!("http://[{no_zone}]:{port}{path}")
    } else {
        format!("http://{no_zone}:{port}{path}")
    }
}

fn event_type_to_action(event_type: SubscriptionEventType) -> &'static str {
    match event_type {
        SubscriptionEventType::ScanAvailableEvent => scan::callback::SCAN_AVAILABLE,
        SubscriptionEventType::ScannerElementsChangeEvent => scan::callback::SCANNER_ELEMENTS_CHANGE,
        SubscriptionEventType::ScannerStatusSummaryEvent => scan::callback::SCANNER_STATUS_SUMMARY,
        SubscriptionEventType::ScannerStatusConditionEvent => scan::callback::SCANNER_STATUS_CONDITION,
        SubscriptionEventType::ScannerStatusConditionClearedEvent => {
            scan::callback::SCANNER_STATUS_CONDITION_CLEARED
        }
        SubscriptionEventType::JobStatusEvent => scan::callback::JOB_STATUS,
        SubscriptionEventType::JobEndStateEvent => scan::callback::JOB_END_STATE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscribe_request_includes_scan_destinations_only_for_scan_available() {
        let cfg = EventingConfig::from_host_port_path(
            "192.168.1.10",
            5000,
            "/wsd/scan",
            Duration::from_secs(300),
        );
        let client = WsEventingClient::new(SoapHttpClient::new().unwrap(), cfg);
        let dests = vec![ScanDestination {
            id: "ctx-1".to_string(),
            display_name: "Scan 300".to_string(),
        }];

        let scan_req = client.build_subscribe_request(
            "http://192.168.1.50/wsd/scan",
            SubscriptionEventType::ScanAvailableEvent,
            "urn:uuid:client-1",
            &dests,
        );
        assert!(scan_req.contains("ScanDestinations"));
        assert!(scan_req.contains("urn:uuid:client-1"));

        let status_req = client.build_subscribe_request(
            "http://192.168.1.50/wsd/scan",
            SubscriptionEventType::ScannerStatusSummaryEvent,
            "urn:uuid:client-2",
            &dests,
        );
        assert!(!status_req.contains("ScanDestinations"));
    }

    #[test]
    fn format_http_endpoint_brackets_ipv6_addresses() {
        assert_eq!(
            format_http_endpoint("192.168.1.10", 5000, "/wsd/scan"),
            "http://192.168.1.10:5000/wsd/scan"
        );
        assert_eq!(
            format_http_endpoint("2001:db8::1", 5000, "/wsd/scan"),
            "http://[2001:db8::1]:5000/wsd/scan"
        );
        assert_eq!(
            format_http_endpoint("[2001:db8::1]", 5000, "/wsd/scan"),
            "http://[2001:db8::1]:5000/wsd/scan"
        );
        assert_eq!(
            format_http_endpoint("fe80::1%en0", 5000, "/wsd/scan"),
            "http://[fe80::1]:5000/wsd/scan"
        );
    }
}
