use anyhow::{Context, Result};
use url::Url;

use crate::models::AppSequence;
use crate::soap::mtom::decode_xml_bytes;
use crate::soap::{
    body_element, child_text, find_child, header_action, header_element, header_message_id,
    header_relates_to, xml_escape,
};
use crate::wsd::{devprof, discovery as wsd_disco, endpoint_url_rank, scan, soap, wsa};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    AddDevice {
        device_id: String,
        mex_addresses: Vec<String>,
        device_type: String,
        app_sequence: AppSequence,
        metadata_version: u32,
    },
    ResolveDevice {
        device_id: String,
    },
    RemoveDevice {
        device_id: String,
        app_sequence: AppSequence,
    },
}

pub(crate) struct ParsedDiscoveryMessage {
    pub(crate) message_id: String,
    pub(crate) action: String,
    pub(crate) relates_to: Option<String>,
    pub(crate) events: Vec<DiscoveryEvent>,
}

pub(crate) fn build_probe_message(message_id: &str) -> String {
    format!(
        r#"<soap:Envelope xmlns:soap="{soap_ns}" xmlns:wsa="{wsa_ns}" xmlns:wsdisco="{disco_ns}" xmlns:devprof="{devprof_ns}"><soap:Header><wsa:Action>{action}</wsa:Action><wsa:MessageID>{msg_id}</wsa:MessageID><wsa:To>{to}</wsa:To></soap:Header><soap:Body><wsdisco:Probe><wsdisco:Types>devprof:Device</wsdisco:Types></wsdisco:Probe></soap:Body></soap:Envelope>"#,
        soap_ns = soap::NS,
        wsa_ns = wsa::NS,
        disco_ns = wsd_disco::NS,
        devprof_ns = devprof::NS,
        action = wsd_disco::ACTION_PROBE,
        msg_id = xml_escape(message_id),
        to = wsd_disco::TO_DISCOVERY,
    )
}

pub(crate) fn build_resolve_message(message_id: &str, device_id: &str) -> String {
    format!(
        r#"<soap:Envelope xmlns:soap="{soap_ns}" xmlns:wsa="{wsa_ns}" xmlns:wsdisco="{disco_ns}"><soap:Header><wsa:Action>{action}</wsa:Action><wsa:MessageID>{msg_id}</wsa:MessageID><wsa:To>{to}</wsa:To></soap:Header><soap:Body><wsdisco:Resolve><wsa:EndpointReference><wsa:Address>{device_id}</wsa:Address></wsa:EndpointReference></wsdisco:Resolve></soap:Body></soap:Envelope>"#,
        soap_ns = soap::NS,
        wsa_ns = wsa::NS,
        disco_ns = wsd_disco::NS,
        action = wsd_disco::ACTION_RESOLVE,
        msg_id = xml_escape(message_id),
        to = wsd_disco::TO_DISCOVERY,
        device_id = xml_escape(device_id),
    )
}

pub(crate) fn parse_discovery_message(
    raw: &[u8],
    prefer_ipv6: bool,
) -> Result<Option<ParsedDiscoveryMessage>> {
    let xml = decode_xml_bytes(raw)?;
    let doc = roxmltree::Document::parse(&xml).context("Invalid discovery XML")?;

    let Some(message_id) = header_message_id(&doc) else {
        return Ok(None);
    };
    let Some(action) = header_action(&doc) else {
        return Ok(None);
    };
    let relates_to = header_relates_to(&doc);

    let app_sequence = header_element(&doc)
        .and_then(|h| find_child(h, wsd_disco::NS, "AppSequence"))
        .and_then(|app| {
            let instance_id = app.attribute("InstanceId")?.parse::<u32>().ok()?;
            let message_number = app.attribute("MessageNumber")?.parse::<u32>().ok()?;
            let sequence_id = app
                .attribute("SequenceId")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            Some(AppSequence {
                instance_id,
                sequence_id,
                message_number,
            })
        });

    let Some(app_sequence) = app_sequence else {
        return Ok(Some(ParsedDiscoveryMessage {
            message_id,
            action,
            relates_to,
            events: Vec::new(),
        }));
    };

    let body = body_element(&doc)?;
    let mut events = Vec::new();

    match action.as_str() {
        wsd_disco::ACTION_HELLO => {
            if let Some(hello) = find_child(body, wsd_disco::NS, "Hello") {
                extract_scanner_match(hello, &app_sequence, true, prefer_ipv6, &mut events);
            }
        }
        wsd_disco::ACTION_BYE => {
            if let Some(bye) = find_child(body, wsd_disco::NS, "Bye")
                && let Some(device_id) = extract_epr_address(bye)
            {
                events.push(DiscoveryEvent::RemoveDevice {
                    device_id,
                    app_sequence,
                });
            }
        }
        wsd_disco::ACTION_PROBE_MATCHES => {
            if let Some(matches) = find_child(body, wsd_disco::NS, "ProbeMatches") {
                for m in matches.children().filter(|n| {
                    n.is_element()
                        && n.tag_name().name() == "ProbeMatch"
                        && n.tag_name().namespace() == Some(wsd_disco::NS)
                }) {
                    extract_scanner_match(m, &app_sequence, true, prefer_ipv6, &mut events);
                }
            }
        }
        wsd_disco::ACTION_RESOLVE_MATCHES => {
            if let Some(matches) = find_child(body, wsd_disco::NS, "ResolveMatches")
                && let Some(m) = find_child(matches, wsd_disco::NS, "ResolveMatch")
            {
                extract_scanner_match(m, &app_sequence, false, prefer_ipv6, &mut events);
            }
        }
        _ => {}
    }

    Ok(Some(ParsedDiscoveryMessage {
        message_id,
        action,
        relates_to,
        events,
    }))
}

fn extract_epr_address(parent: roxmltree::Node<'_, '_>) -> Option<String> {
    find_child(parent, wsa::NS, "EndpointReference")
        .and_then(|epr| child_text(epr, wsa::NS, "Address"))
}

fn extract_scanner_match(
    node: roxmltree::Node<'_, '_>,
    app_sequence: &AppSequence,
    require_types: bool,
    prefer_ipv6: bool,
    out: &mut Vec<DiscoveryEvent>,
) {
    if let Some(types_node) = find_child(node, wsd_disco::NS, "Types") {
        let Some(types_text) = types_node.text() else {
            return;
        };

        let has_scan_device = types_text.split_whitespace().any(|token| {
            let (prefix, local) = match token.split_once(':') {
                Some((p, l)) => (Some(p), l),
                None => (None, token),
            };
            local == scan::DEVICE_TYPE && types_node.lookup_namespace_uri(prefix) == Some(scan::NS)
        });

        if !has_scan_device {
            return;
        }
    } else if require_types {
        return;
    }

    let Some(device_id) = extract_epr_address(node) else {
        return;
    };

    let mut mex_addresses: Vec<String> = child_text(node, wsd_disco::NS, "XAddrs")
        .map(|raw| {
            raw.split_whitespace()
                .filter(|u| {
                    Url::parse(u)
                        .map(|parsed| matches!(parsed.scheme(), "http" | "https"))
                        .unwrap_or(false)
                })
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    if mex_addresses.is_empty() {
        if require_types {
            out.push(DiscoveryEvent::ResolveDevice { device_id });
        }
        return;
    }

    mex_addresses.sort_by_key(|u| {
        Url::parse(u)
            .map(|parsed| endpoint_url_rank(&parsed, prefer_ipv6))
            .unwrap_or((9, 9))
    });

    let metadata_version = child_text(node, wsd_disco::NS, "MetadataVersion")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);

    out.push(DiscoveryEvent::AddDevice {
        device_id,
        mex_addresses,
        device_type: scan::DEVICE_TYPE.to_string(),
        app_sequence: app_sequence.clone(),
        metadata_version,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hello_extracts_scan_device_and_ignores_printer_only() {
        let hello_scanner = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                          xmlns:dp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action>
                <wsa:MessageID>urn:uuid:11111111-1111-1111-1111-111111111111</wsa:MessageID>
                <wsd:AppSequence InstanceId="42" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:Hello>
                  <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-1</wsa:Address></wsa:EndpointReference>
                  <wsd:Types>dp:Device wscn:ScanDeviceType</wsd:Types>
                  <wsd:XAddrs>http://192.168.1.50:80/wsd/mex http://192.168.1.50:80/alt</wsd:XAddrs>
                  <wsd:MetadataVersion>7</wsd:MetadataVersion>
                </wsd:Hello>
              </env:Body>
            </env:Envelope>
        "#;

        let parsed = parse_discovery_message(hello_scanner.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.message_id, "urn:uuid:11111111-1111-1111-1111-111111111111");
        assert_eq!(
            parsed.events,
            vec![DiscoveryEvent::AddDevice {
                device_id: "urn:uuid:scanner-1".to_string(),
                mex_addresses: vec![
                    "http://192.168.1.50:80/wsd/mex".to_string(),
                    "http://192.168.1.50:80/alt".to_string(),
                ],
                device_type: "ScanDeviceType".to_string(),
                app_sequence: AppSequence {
                    instance_id: 42,
                    sequence_id: None,
                    message_number: 1,
                },
                metadata_version: 7,
            }]
        );

        // Default-namespace QName + missing XAddrs emits ResolveDevice
        let hello_no_xaddrs = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action>
                <wsa:MessageID>urn:uuid:no-xaddrs</wsa:MessageID>
                <wsd:AppSequence InstanceId="77" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:Hello>
                  <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-resolve</wsa:Address></wsa:EndpointReference>
                  <wsd:Types xmlns="http://schemas.microsoft.com/windows/2006/08/wdp/scan">ScanDeviceType</wsd:Types>
                  <wsd:MetadataVersion>1</wsd:MetadataVersion>
                </wsd:Hello>
              </env:Body>
            </env:Envelope>
        "#;
        let parsed = parse_discovery_message(hello_no_xaddrs.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            parsed.events,
            vec![DiscoveryEvent::ResolveDevice {
                device_id: "urn:uuid:scanner-resolve".to_string(),
            }]
        );

        let hello_printer = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                          xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action>
                <wsa:MessageID>urn:uuid:22222222-2222-2222-2222-222222222222</wsa:MessageID>
                <wsd:AppSequence InstanceId="10" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:Hello>
                  <wsa:EndpointReference><wsa:Address>urn:uuid:printer-only</wsa:Address></wsa:EndpointReference>
                  <wsd:Types>nprt:PrintDeviceType</wsd:Types>
                  <wsd:XAddrs>http://192.168.1.60:80/wsd/mex</wsd:XAddrs>
                </wsd:Hello>
              </env:Body>
            </env:Envelope>
        "#;
        let parsed = parse_discovery_message(hello_printer.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert!(parsed.events.is_empty());
    }

    #[test]
    fn parse_bye_probe_matches_and_resolve_matches() {
        let bye = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Bye</wsa:Action>
                <wsa:MessageID>urn:uuid:bye-1</wsa:MessageID>
                <wsd:AppSequence InstanceId="99" MessageNumber="2" />
              </env:Header>
              <env:Body>
                <wsd:Bye>
                  <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-1</wsa:Address></wsa:EndpointReference>
                </wsd:Bye>
              </env:Body>
            </env:Envelope>
        "#;
        let parsed = parse_discovery_message(bye.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            parsed.events,
            vec![DiscoveryEvent::RemoveDevice {
                device_id: "urn:uuid:scanner-1".to_string(),
                app_sequence: AppSequence {
                    instance_id: 99,
                    sequence_id: None,
                    message_number: 2,
                },
            }]
        );

        let probe_matches = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                          xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>
                <wsa:MessageID>urn:uuid:pm-1</wsa:MessageID>
                <wsa:RelatesTo>urn:uuid:probe-req-1</wsa:RelatesTo>
                <wsd:AppSequence InstanceId="5" SequenceId="urn:seq:1" MessageNumber="3" />
              </env:Header>
              <env:Body>
                <wsd:ProbeMatches>
                  <wsd:ProbeMatch>
                    <wsa:EndpointReference><wsa:Address>urn:uuid:printer-1</wsa:Address></wsa:EndpointReference>
                    <wsd:Types>nprt:PrintDeviceType</wsd:Types>
                    <wsd:XAddrs>http://192.168.1.10/mex</wsd:XAddrs>
                  </wsd:ProbeMatch>
                  <wsd:ProbeMatch>
                    <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-2</wsa:Address></wsa:EndpointReference>
                    <wsd:Types>wscn:ScanDeviceType</wsd:Types>
                    <wsd:XAddrs>http://[fe80::1]/mex http://192.168.1.20/mex</wsd:XAddrs>
                    <wsd:MetadataVersion>3</wsd:MetadataVersion>
                  </wsd:ProbeMatch>
                </wsd:ProbeMatches>
              </env:Body>
            </env:Envelope>
        "#;
        let parsed = parse_discovery_message(probe_matches.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.relates_to.as_deref(), Some("urn:uuid:probe-req-1"));
        assert_eq!(
            parsed.events,
            vec![DiscoveryEvent::AddDevice {
                device_id: "urn:uuid:scanner-2".to_string(),
                mex_addresses: vec![
                    "http://192.168.1.20/mex".to_string(),
                    "http://[fe80::1]/mex".to_string(),
                ],
                device_type: "ScanDeviceType".to_string(),
                app_sequence: AppSequence {
                    instance_id: 5,
                    sequence_id: Some("urn:seq:1".to_string()),
                    message_number: 3,
                },
                metadata_version: 3,
            }]
        );

        // ResolveMatch without optional d:Types still extracts the resolved XAddrs
        let resolve_matches = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ResolveMatches</wsa:Action>
                <wsa:MessageID>urn:uuid:rm-1</wsa:MessageID>
                <wsd:AppSequence InstanceId="12" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:ResolveMatches>
                  <wsd:ResolveMatch>
                    <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-3</wsa:Address></wsa:EndpointReference>
                    <wsd:XAddrs>http://192.168.1.30/mex</wsd:XAddrs>
                    <wsd:MetadataVersion>9</wsd:MetadataVersion>
                  </wsd:ResolveMatch>
                </wsd:ResolveMatches>
              </env:Body>
            </env:Envelope>
        "#;
        let parsed = parse_discovery_message(resolve_matches.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            parsed.events,
            vec![DiscoveryEvent::AddDevice {
                device_id: "urn:uuid:scanner-3".to_string(),
                mex_addresses: vec!["http://192.168.1.30/mex".to_string()],
                device_type: "ScanDeviceType".to_string(),
                app_sequence: AppSequence {
                    instance_id: 12,
                    sequence_id: None,
                    message_number: 1,
                },
                metadata_version: 9,
            }]
        );
    }

    #[test]
    fn build_probe_and_resolve_messages_contain_expected_fields() {
        let xml = build_probe_message("urn:uuid:probe-1");
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let header = header_element(&doc).unwrap();
        assert_eq!(header_action(&doc).as_deref(), Some(wsd_disco::ACTION_PROBE));
        assert_eq!(header_message_id(&doc).as_deref(), Some("urn:uuid:probe-1"));
        assert_eq!(
            child_text(header, wsa::NS, "To").as_deref(),
            Some(wsd_disco::TO_DISCOVERY)
        );
        assert!(find_child(header, wsd_disco::NS, "AppSequence").is_none());
        assert!(xml.contains("devprof:Device"));

        let res_xml = build_resolve_message("urn:uuid:res-1", "urn:uuid:scanner-9");
        let res_doc = roxmltree::Document::parse(&res_xml).unwrap();
        let res_header = header_element(&res_doc).unwrap();
        assert_eq!(
            header_action(&res_doc).as_deref(),
            Some(wsd_disco::ACTION_RESOLVE)
        );
        assert_eq!(
            child_text(res_header, wsa::NS, "To").as_deref(),
            Some(wsd_disco::TO_DISCOVERY)
        );
        let resolve = find_child(body_element(&res_doc).unwrap(), wsd_disco::NS, "Resolve").unwrap();
        assert_eq!(
            extract_epr_address(resolve).as_deref(),
            Some("urn:uuid:scanner-9")
        );
    }
}
