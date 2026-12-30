use anyhow::{Result, bail};
use roxmltree::Node;
use url::{Host, Url};

use crate::models::ScanDeviceMetadata;
use crate::soap::client::SoapHttpClient;
use crate::soap::{body_element, child_text, create_request, find_child};
use crate::wsd::{devprof, mex, scan, transfer, wsa};

#[derive(Clone)]
pub struct WsTransferClient {
    soap: SoapHttpClient,
}

impl WsTransferClient {
    pub fn new(soap: SoapHttpClient) -> Self {
        Self { soap }
    }

    pub async fn get_scan_device_metadata(
        &self,
        device_id: &str,
        mex_address: &str,
    ) -> Result<ScanDeviceMetadata> {
        let request = create_request(transfer::ACTION_GET, device_id, None, None, &[]);
        self.soap
            .send_and_parse(
                mex_address,
                transfer::ACTION_GET,
                &request,
                None,
                false,
                |doc, _| parse_metadata_doc(doc, device_id, Some(mex_address)),
            )
            .await
    }
}

#[cfg(test)]
fn parse_metadata(
    envelope_xml: &str,
    device_id: &str,
    mex_address: Option<&str>,
) -> Result<ScanDeviceMetadata> {
    let doc = roxmltree::Document::parse(envelope_xml)?;
    parse_metadata_doc(&doc, device_id, mex_address)
}

fn parse_metadata_doc(
    doc: &roxmltree::Document<'_>,
    device_id: &str,
    mex_address: Option<&str>,
) -> Result<ScanDeviceMetadata> {
    let body = body_element(doc)?;
    let metadata = find_child(body, mex::NS, "Metadata")
        .ok_or_else(|| anyhow::anyhow!("Failed to parse metadata: Metadata element is missing"))?;

    let mut this_device = None;
    let mut this_model = None;
    let mut host_relationships = Vec::new();

    for section in metadata
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "MetadataSection" && n.tag_name().namespace() == Some(mex::NS))
    {
        match section.attribute("Dialect") {
            Some(devprof::DIALECT_THIS_DEVICE) => {
                this_device = find_child(section, devprof::NS, "ThisDevice")
            }
            Some(devprof::DIALECT_THIS_MODEL) => {
                this_model = find_child(section, devprof::NS, "ThisModel")
            }
            Some(devprof::DIALECT_RELATIONSHIP) => {
                for rel in section.children().filter(|n| {
                    n.is_element()
                        && n.tag_name().name() == "Relationship"
                        && n.tag_name().namespace() == Some(devprof::NS)
                        && n.attribute("Type") == Some(devprof::RELATIONSHIP_HOST)
                }) {
                    host_relationships.push(rel);
                }
            }
            _ => {}
        }
    }

    let (Some(this_device), Some(this_model)) = (this_device, this_model) else {
        bail!("Failed to parse metadata sections");
    };

    if host_relationships.is_empty() {
        bail!("Failed to parse metadata sections: no host Relationship found");
    }

    let hosted_scanner = host_relationships
        .into_iter()
        .flat_map(|rel| {
            rel.children().filter(|n| {
                n.is_element()
                    && n.tag_name().name() == "Hosted"
                    && n.tag_name().namespace() == Some(devprof::NS)
            })
        })
        .find(|hosted| is_scanner_hosted_service(*hosted))
        .ok_or_else(|| anyhow::anyhow!("Device metadata has no Hosted service of type ScannerServiceType"))?;

    let candidate_eprs: Vec<String> = hosted_scanner
        .children()
        .filter(|n| {
            n.is_element()
                && n.tag_name().name() == "EndpointReference"
                && n.tag_name().namespace() == Some(wsa::NS)
        })
        .filter_map(|epr| child_text(epr, wsa::NS, "Address"))
        .collect();

    let scan_service_address = select_best_epr(&candidate_eprs, mex_address)
        .ok_or_else(|| anyhow::anyhow!("Device {device_id} scan service has no EndpointReference address"))?;

    let model_name = select_localized_text(this_model, devprof::NS, "ModelName")
        .unwrap_or_else(|| "Unknown".to_string());
    let serial_number = child_text(this_device, devprof::NS, "SerialNumber").unwrap_or_default();

    Ok(ScanDeviceMetadata {
        model_name,
        serial_number,
        scan_service_address,
    })
}

fn select_localized_text(parent: Node<'_, '_>, ns: &str, local_name: &str) -> Option<String> {
    let mut first = None;
    let mut english = None;

    for node in parent.children().filter(|n| {
        n.is_element() && n.tag_name().name() == local_name && n.tag_name().namespace() == Some(ns)
    }) {
        let Some(text) = node.text().map(str::trim).filter(|t| !t.is_empty()) else {
            continue;
        };
        if first.is_none() {
            first = Some(text.to_string());
        }
        let lang = node.attribute(("http://www.w3.org/XML/1998/namespace", "lang"));
        match lang {
            None => return Some(text.to_string()),
            Some(l) if l.to_ascii_lowercase().starts_with("en") && english.is_none() => {
                english = Some(text.to_string());
            }
            _ => {}
        }
    }

    english.or(first)
}

fn select_best_epr(candidates: &[String], mex_address: Option<&str>) -> Option<String> {
    if candidates.is_empty() {
        return None;
    }
    let mex_url = mex_address.and_then(|m| Url::parse(m).ok());
    let prefer_ipv6 = mex_url
        .as_ref()
        .is_some_and(|u| matches!(u.host(), Some(Host::Ipv6(_))));

    candidates
        .iter()
        .min_by_key(|addr| epr_priority(addr, mex_url.as_ref(), prefer_ipv6))
        .cloned()
}

fn epr_priority(addr: &str, mex_url: Option<&Url>, prefer_ipv6: bool) -> (u8, u8, u8) {
    let Ok(url) = Url::parse(addr) else {
        return (9, 9, 9);
    };
    let scheme_rank = match url.scheme() {
        "http" => 0,
        "https" => 1,
        _ => 2,
    };
    let host_match_rank = match (mex_url.and_then(|m| m.host()), url.host()) {
        (Some(mh), Some(uh)) if mh == uh => 0,
        _ => 1,
    };
    let family_rank = match url.host() {
        Some(Host::Ipv4(_)) => {
            if prefer_ipv6 {
                1
            } else {
                0
            }
        }
        Some(Host::Ipv6(v6)) => {
            if v6.is_unicast_link_local() {
                3
            } else if prefer_ipv6 {
                0
            } else {
                2
            }
        }
        Some(Host::Domain(_)) => 1,
        None => 4,
    };
    (host_match_rank, family_rank, scheme_rank)
}

fn is_scanner_hosted_service(hosted: Node<'_, '_>) -> bool {
    let Some(types_node) = find_child(hosted, devprof::NS, "Types") else {
        return false;
    };
    let Some(text) = types_node.text() else {
        return false;
    };

    text.split_whitespace().any(|token| {
        let (prefix, local) = match token.split_once(':') {
            Some((p, l)) => (Some(p), l),
            None => (None, token),
        };
        local == scan::SERVICE_TYPE && types_node.lookup_namespace_uri(prefix) == Some(scan::NS)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_metadata_extracts_canon_wscn_endpoint() {
        let xml = r#"
        <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                      xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                      xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print"
                      xmlns:devprof="http://schemas.xmlsoap.org/ws/2006/02/devprof"
                      xmlns:mex="http://schemas.xmlsoap.org/ws/2004/09/mex"
                      xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                      xmlns:msu="http://www.canon.com/ns/active/msu">
          <env:Body>
            <mex:Metadata>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice">
                <devprof:ThisDevice><devprof:SerialNumber>RUV39748</devprof:SerialNumber></devprof:ThisDevice>
              </mex:MetadataSection>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel">
                <devprof:ThisModel><devprof:ModelName>Canon MF220 Series</devprof:ModelName></devprof:ThisModel>
              </mex:MetadataSection>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship">
                <devprof:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host">
                  <devprof:Hosted>
                    <wsa:EndpointReference><wsa:Address>http://192.168.8.166:80/wsd/print</wsa:Address></wsa:EndpointReference>
                    <devprof:Types>nprt:PrinterServiceType</devprof:Types>
                  </devprof:Hosted>
                  <devprof:Hosted>
                    <wsa:EndpointReference><wsa:Address>http://192.168.8.166:80/active/msu/scan</wsa:Address></wsa:EndpointReference>
                    <devprof:Types>msu:ScannerServiceType</devprof:Types>
                  </devprof:Hosted>
                  <devprof:Hosted>
                    <wsa:EndpointReference><wsa:Address>http://192.168.8.166:80/wsd/scan</wsa:Address></wsa:EndpointReference>
                    <devprof:Types>wscn:ScannerServiceType</devprof:Types>
                  </devprof:Hosted>
                </devprof:Relationship>
              </mex:MetadataSection>
            </mex:Metadata>
          </env:Body>
        </env:Envelope>
        "#;

        let meta = parse_metadata(xml, "urn:uuid:canon-1", Some("http://192.168.8.166:80/wsd/mex")).unwrap();
        assert_eq!(meta.serial_number, "RUV39748");
        assert_eq!(meta.model_name, "Canon MF220 Series");
        assert_eq!(meta.scan_service_address, "http://192.168.8.166:80/wsd/scan");
    }

    #[test]
    fn parse_metadata_supports_multiple_relationships_default_ns_qname_and_multiple_eprs() {
        let xml = r#"
        <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                      xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                      xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print"
                      xmlns:devprof="http://schemas.xmlsoap.org/ws/2006/02/devprof"
                      xmlns:mex="http://schemas.xmlsoap.org/ws/2004/09/mex">
          <env:Body>
            <mex:Metadata>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice">
                <devprof:ThisDevice><devprof:SerialNumber>MULTI-1</devprof:SerialNumber></devprof:ThisDevice>
              </mex:MetadataSection>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel">
                <devprof:ThisModel>
                  <devprof:ModelName xml:lang="fr">Imprimante</devprof:ModelName>
                  <devprof:ModelName xml:lang="en-US">Multi MFP</devprof:ModelName>
                </devprof:ThisModel>
              </mex:MetadataSection>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship">
                <devprof:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host">
                  <devprof:Hosted>
                    <wsa:EndpointReference><wsa:Address>http://[fe80::1]/wsd/scan</wsa:Address></wsa:EndpointReference>
                    <wsa:EndpointReference><wsa:Address>http://192.168.1.50:80/wsd/scan</wsa:Address></wsa:EndpointReference>
                    <devprof:Types xmlns="http://schemas.microsoft.com/windows/2006/08/wdp/scan">ScannerServiceType</devprof:Types>
                  </devprof:Hosted>
                </devprof:Relationship>
              </mex:MetadataSection>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship">
                <devprof:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host">
                  <devprof:Hosted>
                    <wsa:EndpointReference><wsa:Address>http://192.168.1.50:80/wsd/print</wsa:Address></wsa:EndpointReference>
                    <devprof:Types>nprt:PrinterServiceType</devprof:Types>
                  </devprof:Hosted>
                </devprof:Relationship>
              </mex:MetadataSection>
            </mex:Metadata>
          </env:Body>
        </env:Envelope>
        "#;

        let meta = parse_metadata(xml, "urn:uuid:multi-1", Some("http://192.168.1.50:80/wsd/mex")).unwrap();
        assert_eq!(meta.model_name, "Multi MFP");
        assert_eq!(meta.scan_service_address, "http://192.168.1.50:80/wsd/scan");
    }

    #[test]
    fn parse_metadata_errors_when_scanner_service_missing() {
        let printer_only = r#"
        <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                      xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                      xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print"
                      xmlns:devprof="http://schemas.xmlsoap.org/ws/2006/02/devprof"
                      xmlns:mex="http://schemas.xmlsoap.org/ws/2004/09/mex">
          <env:Body>
            <mex:Metadata>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice">
                <devprof:ThisDevice><devprof:SerialNumber>SN</devprof:SerialNumber></devprof:ThisDevice>
              </mex:MetadataSection>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel">
                <devprof:ThisModel><devprof:ModelName>Printer</devprof:ModelName></devprof:ThisModel>
              </mex:MetadataSection>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship">
                <devprof:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host">
                  <devprof:Hosted>
                    <wsa:EndpointReference><wsa:Address>http://192.168.8.166/print</wsa:Address></wsa:EndpointReference>
                    <devprof:Types>nprt:PrinterServiceType</devprof:Types>
                  </devprof:Hosted>
                </devprof:Relationship>
              </mex:MetadataSection>
            </mex:Metadata>
          </env:Body>
        </env:Envelope>
        "#;

        assert!(parse_metadata(printer_only, "urn:uuid:p1", None).is_err());
    }
}
