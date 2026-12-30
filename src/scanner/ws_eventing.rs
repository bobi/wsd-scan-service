use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration as ChronoDuration, Months, NaiveDateTime, Utc};
use tracing::warn;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::models::{ScanDestination, Subscription, SubscriptionEventType};
use crate::soap::client::SoapHttpClient;
use crate::soap::{body_element, child_text, create_request, find_child, xml_escape};
use crate::wsd::{devprof, eventing, scan, wsa};

#[derive(Clone)]
pub struct WsEventingClient {
    soap: SoapHttpClient,
    config: Arc<AppConfig>,
}

impl WsEventingClient {
    pub fn new(soap: SoapHttpClient, config: Arc<AppConfig>) -> Self {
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
        let expires = format_iso8601_seconds(self.config.subscription_ttl);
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
        let endpoint = format_http_endpoint(&self.config.ip, self.config.port, &self.config.endpoint);
        let expires = format_iso8601_seconds(self.config.subscription_ttl);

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

        let ep_escaped = xml_escape(&endpoint);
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

fn format_http_endpoint(host: &str, port: u16, path: &str) -> String {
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

fn extract_wse_identifier(manager: roxmltree::Node<'_, '_>) -> Option<String> {
    for container_name in ["ReferenceParameters", "ReferenceProperties"] {
        if let Some(id) = find_child(manager, wsa::NS, container_name)
            .and_then(|rp| child_text(rp, eventing::NS, "Identifier"))
        {
            return Some(id);
        }
    }
    None
}

/// Serializes all child elements of `<wsa:ReferenceProperties>` and `<wsa:ReferenceParameters>`
/// into self-contained XML header blocks preserving namespaces and attributes verbatim (WS-Addressing §2.3).
fn serialize_epr_reference_headers(epr: roxmltree::Node<'_, '_>) -> String {
    let mut out = String::new();
    for container_name in ["ReferenceProperties", "ReferenceParameters"] {
        if let Some(container) = find_child(epr, wsa::NS, container_name) {
            for child in container.children().filter(|n| n.is_element()) {
                serialize_node_standalone(child, &mut out);
            }
        }
    }
    out
}

fn serialize_node_standalone(root: roxmltree::Node<'_, '_>, out: &mut String) {
    let mut ns_decls: Vec<(Option<&str>, &str)> = Vec::new();
    let mut declared: HashMap<Option<&str>, &str> = HashMap::new();

    for node in root.descendants() {
        if !node.is_element() {
            continue;
        }
        if let Some(uri) = node.tag_name().namespace() {
            let prefix = node.lookup_prefix(uri);
            if declared.get(&prefix) != Some(&uri) {
                declared.insert(prefix, uri);
                ns_decls.push((prefix, uri));
            }
        }
        for attr in node.attributes() {
            if let Some(uri) = attr.namespace()
                && uri != "http://www.w3.org/XML/1998/namespace"
            {
                let prefix = node.lookup_prefix(uri);
                if declared.get(&prefix) != Some(&uri) {
                    declared.insert(prefix, uri);
                    ns_decls.push((prefix, uri));
                }
            }
        }
    }

    serialize_element(root, &ns_decls, out);
}

fn serialize_element(
    node: roxmltree::Node<'_, '_>,
    extra_ns_decls: &[(Option<&str>, &str)],
    out: &mut String,
) {
    let local = node.tag_name().name();
    let tag = match node.tag_name().namespace().and_then(|uri| node.lookup_prefix(uri)) {
        Some(prefix) => format!("{prefix}:{local}"),
        None => local.to_string(),
    };

    out.push('<');
    out.push_str(&tag);

    for (prefix, uri) in extra_ns_decls {
        match prefix {
            Some(p) => out.push_str(&format!(r#" xmlns:{p}="{}""#, xml_escape(uri))),
            None => out.push_str(&format!(r#" xmlns="{}""#, xml_escape(uri))),
        }
    }

    for attr in node.attributes() {
        let attr_name = match attr.namespace() {
            Some("http://www.w3.org/XML/1998/namespace") => format!("xml:{}", attr.name()),
            Some(uri) => match node.lookup_prefix(uri) {
                Some(p) => format!("{p}:{}", attr.name()),
                None => attr.name().to_string(),
            },
            None => attr.name().to_string(),
        };
        out.push_str(&format!(r#" {attr_name}="{}""#, xml_escape(attr.value())));
    }

    if !node.has_children() {
        out.push_str(" />");
        return;
    }

    out.push('>');
    for child in node.children() {
        if child.is_element() {
            serialize_element(child, &[], out);
        } else if child.is_text()
            && let Some(text) = child.text()
        {
            out.push_str(&xml_escape(text));
        }
    }
    out.push_str("</");
    out.push_str(&tag);
    out.push('>');
}

fn event_type_to_action(event_type: SubscriptionEventType) -> &'static str {
    match event_type {
        SubscriptionEventType::ScanAvailableEvent => scan::callback::SCAN_AVAILABLE,
        SubscriptionEventType::ScannerElementsChangeEvent => scan::callback::SCANNER_ELEMENTS_CHANGE,
        SubscriptionEventType::ScannerStatusSummaryEvent => scan::callback::SCANNER_STATUS_SUMMARY,
        SubscriptionEventType::ScannerStatusConditionEvent => scan::callback::SCANNER_STATUS_CONDITION,
        SubscriptionEventType::ScannerStatusConditionClearedEvent => scan::callback::SCANNER_STATUS_CONDITION_CLEARED,
        SubscriptionEventType::JobStatusEvent => scan::callback::JOB_STATUS,
        SubscriptionEventType::JobEndStateEvent => scan::callback::JOB_END_STATE,
    }
}

fn format_iso8601_seconds(total_secs: u64) -> String {
    if total_secs > 0 && total_secs.is_multiple_of(3600) {
        format!("PT{}H", total_secs / 3600)
    } else if total_secs > 0 && total_secs.is_multiple_of(60) {
        format!("PT{}M", total_secs / 60)
    } else {
        format!("PT{total_secs}S")
    }
}

/// Parses a WS-Eventing `<wse:Expires>` value, which may be either a non-negative `xs:duration`
/// (e.g. `PT5M`, `P0Y0M0DT30H0M0S`, `P1DT2H3M4.5S`) or an `xs:dateTime`
/// (e.g. `2026-12-30T12:00:00Z`, `2004-07-01T00:00:00.000-00:00`).
fn parse_ws_expires(input: &str, base: DateTime<Utc>) -> Result<DateTime<Utc>> {
    let s = input.trim();
    if s.starts_with('-') {
        bail!("WS-Eventing Expires must not be negative: '{input}'");
    }
    if s.starts_with('P') {
        return add_xsd_duration(base, s);
    }

    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f") {
        return Ok(naive.and_utc());
    }

    bail!("Invalid WS-Eventing Expires value (expected xs:duration or xs:dateTime): '{input}'")
}

/// Adds a non-negative ISO 8601 / XML Schema `xs:duration` (`P[nY][nM][nD][T[nH][nM][n[.n]S]]`)
/// to `base`.
fn add_xsd_duration(base: DateTime<Utc>, input: &str) -> Result<DateTime<Utc>> {
    let Some(rest) = input.strip_prefix('P') else {
        bail!("Invalid ISO 8601 duration: '{input}'");
    };

    let mut in_time = false;
    let mut saw_time_component = false;
    let mut num_buf = String::new();
    let mut total_months: u32 = 0;
    let mut total_millis: f64 = 0.0;
    let mut parsed_any = false;

    for ch in rest.chars() {
        if ch == 'T' {
            if in_time || !num_buf.is_empty() {
                bail!("Invalid ISO 8601 duration: '{input}'");
            }
            in_time = true;
            continue;
        }
        if ch.is_ascii_digit() || ch == '.' {
            num_buf.push(ch);
            continue;
        }

        if num_buf.is_empty() {
            bail!("Missing number before '{ch}' in ISO 8601 duration '{input}'");
        }

        match (in_time, ch) {
            (false, 'Y') => {
                let years: u32 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid years in ISO 8601 duration '{input}'"))?;
                total_months = total_months
                    .checked_add(years.checked_mul(12).context("Duration years overflow")?)
                    .context("Duration months overflow")?;
            }
            (false, 'M') => {
                let months: u32 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid months in ISO 8601 duration '{input}'"))?;
                total_months = total_months
                    .checked_add(months)
                    .context("Duration months overflow")?;
            }
            (false, 'D') => {
                let days: u64 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid days in ISO 8601 duration '{input}'"))?;
                total_millis += (days as f64) * 86_400_000.0;
            }
            (false, 'W') => {
                let weeks: u64 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid weeks in ISO 8601 duration '{input}'"))?;
                total_millis += (weeks as f64) * 7.0 * 86_400_000.0;
            }
            (true, 'H') => {
                let hours: u64 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid hours in ISO 8601 duration '{input}'"))?;
                total_millis += (hours as f64) * 3_600_000.0;
                saw_time_component = true;
            }
            (true, 'M') => {
                let mins: u64 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid minutes in ISO 8601 duration '{input}'"))?;
                total_millis += (mins as f64) * 60_000.0;
                saw_time_component = true;
            }
            (true, 'S') => {
                let secs: f64 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid seconds in ISO 8601 duration '{input}'"))?;
                total_millis += secs * 1_000.0;
                saw_time_component = true;
            }
            _ => bail!("Unsupported ISO 8601 duration unit '{ch}' in '{input}'"),
        }

        num_buf.clear();
        parsed_any = true;
    }

    if !parsed_any || !num_buf.is_empty() || (in_time && !saw_time_component) {
        bail!("Invalid ISO 8601 duration: '{input}'");
    }

    let with_months = if total_months > 0 {
        base.checked_add_months(Months::new(total_months))
            .ok_or_else(|| anyhow::anyhow!("Duration out of DateTime range: '{input}'"))?
    } else {
        base
    };

    with_months
        .checked_add_signed(ChronoDuration::milliseconds(total_millis.round() as i64))
        .ok_or_else(|| anyhow::anyhow!("Duration out of DateTime range: '{input}'"))
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn ws_expires_parses_durations_and_datetimes() {
        assert_eq!(format_iso8601_seconds(3600), "PT1H");
        assert_eq!(format_iso8601_seconds(300), "PT5M");
        assert_eq!(format_iso8601_seconds(45), "PT45S");

        let base = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();

        assert_eq!(
            (parse_ws_expires("PT1H", base).unwrap() - base).num_seconds(),
            3600
        );
        assert_eq!(
            (parse_ws_expires("PT30M", base).unwrap() - base).num_seconds(),
            1800
        );
        assert_eq!(
            (parse_ws_expires("P1DT2H3M4S", base).unwrap() - base).num_seconds(),
            93_784
        );
        // Canonical WSDScanService / WS-Eventing spec example
        assert_eq!(
            (parse_ws_expires("P0Y0M0DT30H0M0S", base).unwrap() - base).num_seconds(),
            30 * 3600
        );
        assert_eq!(
            parse_ws_expires("P1Y2M3DT4H5M6.5S", base).unwrap(),
            Utc.with_ymd_and_hms(2027, 3, 4, 4, 5, 6).unwrap()
                + ChronoDuration::milliseconds(500)
        );

        // xs:dateTime formats (RFC 3339 with Z, -00:00, offset, and naive UTC)
        assert_eq!(
            parse_ws_expires("2004-07-01T00:00:00.000-00:00", base).unwrap(),
            Utc.with_ymd_and_hms(2004, 7, 1, 0, 0, 0).unwrap()
        );
        assert_eq!(
            parse_ws_expires("2026-12-30T14:00:00+02:00", base).unwrap(),
            Utc.with_ymd_and_hms(2026, 12, 30, 12, 0, 0).unwrap()
        );
        assert_eq!(
            parse_ws_expires("2026-12-30T12:00:00", base).unwrap(),
            Utc.with_ymd_and_hms(2026, 12, 30, 12, 0, 0).unwrap()
        );

        // Reject negative and malformed values
        assert!(parse_ws_expires("-PT5M", base).is_err());
        assert!(parse_ws_expires("P", base).is_err());
        assert!(parse_ws_expires("PT", base).is_err());
        assert!(parse_ws_expires("P1DT", base).is_err());
        assert!(parse_ws_expires("invalid", base).is_err());
    }

    #[test]
    fn epr_reference_headers_preserve_properties_and_custom_parameters_without_must_understand() {
        let xml = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                          xmlns:ow="http://www.example.org/oceanwatch">
              <env:Body>
                <wse:SubscribeResponse>
                  <wse:SubscriptionManager>
                    <wsa:Address>http://192.168.1.50/subscriptions/42</wsa:Address>
                    <wsa:ReferenceProperties>
                      <ow:MyId>28</ow:MyId>
                    </wsa:ReferenceProperties>
                    <wsa:ReferenceParameters>
                      <wse:Identifier>urn:uuid:sub-42</wse:Identifier>
                      <ow:Scope kind="scan">front</ow:Scope>
                    </wsa:ReferenceParameters>
                  </wse:SubscriptionManager>
                </wse:SubscribeResponse>
              </env:Body>
            </env:Envelope>
        "#;
        let doc = roxmltree::Document::parse(xml).unwrap();
        let body = body_element(&doc).unwrap();
        let mgr = find_child(body, eventing::NS, "SubscribeResponse")
            .and_then(|r| find_child(r, eventing::NS, "SubscriptionManager"))
            .unwrap();

        assert_eq!(
            extract_wse_identifier(mgr).as_deref(),
            Some("urn:uuid:sub-42")
        );
        let headers = serialize_epr_reference_headers(mgr);
        assert!(!headers.contains("mustUnderstand"));

        // Verify serialized headers parse cleanly inside a fresh SOAP envelope
        let wrapped = create_request(
            eventing::ACTION_RENEW,
            "http://192.168.1.50/subscriptions/42",
            Some("<wse:Renew />"),
            Some(&headers),
            &[("wse", eventing::NS)],
        );
        let wdoc = roxmltree::Document::parse(&wrapped).unwrap();
        let header = find_child(wdoc.root_element(), crate::wsd::soap::NS, "Header").unwrap();
        assert_eq!(
            child_text(header, "http://www.example.org/oceanwatch", "MyId").as_deref(),
            Some("28")
        );
        assert_eq!(
            child_text(header, eventing::NS, "Identifier").as_deref(),
            Some("urn:uuid:sub-42")
        );
        let scope = find_child(header, "http://www.example.org/oceanwatch", "Scope").unwrap();
        assert_eq!(scope.attribute("kind"), Some("scan"));
        assert_eq!(scope.text(), Some("front"));
    }

    #[test]
    fn subscribe_request_includes_scan_destinations_only_for_scan_available() {
        let cfg = AppConfig {
            ip: "192.168.1.10".to_string(),
            port: 5000,
            output_dir: "/tmp".to_string(),
            endpoint: "/wsd/scan".to_string(),
            subscription_ttl: 300,
            removal_grace_ms: 1000,
            renew_check_interval: 10,
            renew_threshold: 60,
            sane: None,
            wsd: None,
            mfnp: None,
            profiles: vec![],
            discovery: crate::config::DiscoveryConfig::default(),
        };
        let client = WsEventingClient::new(SoapHttpClient::new().unwrap(), Arc::new(cfg));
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
