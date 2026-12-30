pub mod client;
pub mod mtom;

use std::fmt;

use roxmltree::{Document, Node};
use thiserror::Error;
use uuid::Uuid;

use crate::wsd::{soap, wsa};

#[derive(Debug, Error)]
pub struct SoapFaultError {
    pub code: Option<String>,
    pub subcode: Option<String>,
    pub subcode_namespace: Option<String>,
    pub subcode_local: Option<String>,
    pub reason: Option<String>,
    pub detail: Option<String>,
}

impl SoapFaultError {
    pub fn subcode_local(&self) -> Option<&str> {
        self.subcode_local.as_deref()
    }

    pub fn has_subcode(&self, expected_ns: &str, expected_local: &str) -> bool {
        self.subcode_local.as_deref() == Some(expected_local)
            && self
                .subcode_namespace
                .as_deref()
                .is_none_or(|ns| ns == expected_ns)
    }
}

impl fmt::Display for SoapFaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code_part = match (&self.code, &self.subcode) {
            (Some(c), Some(s)) => format!("{c}/{s}"),
            (Some(c), None) => c.clone(),
            (None, Some(s)) => s.clone(),
            (None, None) => "Unknown".to_string(),
        };
        match &self.reason {
            Some(r) if !r.is_empty() => write!(f, "SOAP Fault ({code_part}): {r}"),
            _ => write!(f, "SOAP Fault ({code_part})"),
        }
    }
}

pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn create_request(
    action: &str,
    to: &str,
    body_xml: Option<&str>,
    extra_headers_xml: Option<&str>,
    extra_xmlns: &[(&str, &str)],
) -> String {
    let mut ns_attrs = format!(r#"xmlns:s="{}" xmlns:a="{}""#, soap::NS, wsa::NS);
    for (prefix, uri) in extra_xmlns {
        ns_attrs.push_str(&format!(r#" xmlns:{prefix}="{uri}""#));
    }

    let message_id = format!("urn:uuid:{}", Uuid::new_v4());
    let extra_headers = extra_headers_xml.unwrap_or("");
    let body = body_xml.unwrap_or("");

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope {ns_attrs}><s:Header><a:Action s:mustUnderstand="1">{action}</a:Action><a:MessageID>{message_id}</a:MessageID><a:ReplyTo><a:Address>{anon}</a:Address></a:ReplyTo><a:To s:mustUnderstand="1">{to}</a:To>{extra_headers}</s:Header><s:Body>{body}</s:Body></s:Envelope>"#,
        action = xml_escape(action),
        anon = wsa::ANONYMOUS,
        to = xml_escape(to),
    )
}

pub fn create_response(action: Option<&str>, relates_to: Option<&str>, body_xml: Option<&str>) -> String {
    let mut header = String::new();
    if let Some(a) = action
        && !a.is_empty()
    {
        header.push_str(&format!(
            r#"<a:Action s:mustUnderstand="1">{}</a:Action>"#,
            xml_escape(a)
        ));
    }
    if let Some(r) = relates_to
        && !r.is_empty()
    {
        header.push_str(&format!("<a:RelatesTo>{}</a:RelatesTo>", xml_escape(r)));
    }
    let body = body_xml.unwrap_or("");

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="{s}" xmlns:a="{a}"><s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>"#,
        s = soap::NS,
        a = wsa::NS,
    )
}

/// Builds a SOAP 1.2 Fault envelope with WS-Addressing headers (`Action`, `To`, optional `RelatesTo`)
/// and optional `<s:NotUnderstood>` header block for `s:MustUnderstand` faults.
pub fn create_soap_fault(
    code: &str,
    subcode: Option<&str>,
    reason: &str,
    relates_to: Option<&str>,
    not_understood: Option<(Option<&str>, &str)>,
) -> String {
    let mut header = format!(
        r#"<a:Action s:mustUnderstand="1">{action}</a:Action><a:To>{anon}</a:To>"#,
        action = wsa::ACTION_FAULT,
        anon = wsa::ANONYMOUS,
    );
    if let Some(r) = relates_to
        && !r.is_empty()
    {
        header.push_str(&format!("<a:RelatesTo>{}</a:RelatesTo>", xml_escape(r)));
    }
    if let Some((ns_opt, local)) = not_understood {
        match ns_opt {
            Some(ns) => header.push_str(&format!(
                r#"<s:NotUnderstood qname="nu:{local}" xmlns:nu="{ns}" />"#,
                local = xml_escape(local),
                ns = xml_escape(ns),
            )),
            None => header.push_str(&format!(
                r#"<s:NotUnderstood qname="{local}" />"#,
                local = xml_escape(local),
            )),
        }
    }

    let subcode_xml = match subcode {
        Some(sc) if !sc.is_empty() => format!(
            "<s:Subcode><s:Value>{}</s:Value></s:Subcode>",
            xml_escape(sc)
        ),
        _ => String::new(),
    };

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="{s}" xmlns:a="{a}"><s:Header>{header}</s:Header><s:Body><s:Fault><s:Code><s:Value>{code}</s:Value>{subcode_xml}</s:Code><s:Reason><s:Text xml:lang="en">{reason}</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#,
        s = soap::NS,
        a = wsa::NS,
        code = xml_escape(code),
        reason = xml_escape(reason),
    )
}

pub fn find_child<'a, 'input>(
    parent: Node<'a, 'input>,
    ns: &str,
    local_name: &str,
) -> Option<Node<'a, 'input>> {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == local_name && n.tag_name().namespace() == Some(ns))
}

pub fn child_text(parent: Node<'_, '_>, ns: &str, local_name: &str) -> Option<String> {
    find_child(parent, ns, local_name)
        .and_then(|n| n.text())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

pub fn header_element<'a, 'input>(doc: &'a Document<'input>) -> Option<Node<'a, 'input>> {
    find_child(doc.root_element(), soap::NS, "Header")
}

pub fn body_element<'a, 'input>(doc: &'a Document<'input>) -> anyhow::Result<Node<'a, 'input>> {
    find_child(doc.root_element(), soap::NS, "Body")
        .ok_or_else(|| anyhow::anyhow!("SOAP message does not contain a Body element"))
}

pub fn header_action(doc: &Document<'_>) -> Option<String> {
    header_element(doc).and_then(|h| child_text(h, wsa::NS, "Action"))
}

pub fn header_message_id(doc: &Document<'_>) -> Option<String> {
    header_element(doc).and_then(|h| child_text(h, wsa::NS, "MessageID"))
}

pub fn header_relates_to(doc: &Document<'_>) -> Option<String> {
    header_element(doc).and_then(|h| child_text(h, wsa::NS, "RelatesTo"))
}

pub fn check_fault(doc: &Document<'_>) -> Result<(), Box<SoapFaultError>> {
    let Some(body) = find_child(doc.root_element(), soap::NS, "Body") else {
        return Ok(());
    };
    let Some(fault) = find_child(body, soap::NS, "Fault") else {
        return Ok(());
    };

    let code_node = find_child(fault, soap::NS, "Code");
    let code = code_node.and_then(|c| child_text(c, soap::NS, "Value"));
    let subcode_val_node = code_node
        .and_then(|c| find_child(c, soap::NS, "Subcode"))
        .and_then(|s| find_child(s, soap::NS, "Value"));
    let subcode = subcode_val_node
        .and_then(|n| n.text())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let (subcode_namespace, subcode_local) = match (&subcode_val_node, &subcode) {
        (Some(node), Some(raw)) => {
            let (prefix, local) = match raw.split_once(':') {
                Some((p, l)) => (Some(p), l),
                None => (None, raw.as_str()),
            };
            (
                node.lookup_namespace_uri(prefix).map(str::to_string),
                Some(local.to_string()),
            )
        }
        _ => (None, None),
    };
    let reason = find_child(fault, soap::NS, "Reason").and_then(|r| child_text(r, soap::NS, "Text"));
    let detail = find_child(fault, soap::NS, "Detail").and_then(|d| {
        let collected: String = d
            .descendants()
            .filter(|n| n.is_text())
            .filter_map(|n| n.text())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if collected.is_empty() {
            None
        } else {
            Some(collected)
        }
    });

    Err(Box::new(SoapFaultError {
        code,
        subcode,
        subcode_namespace,
        subcode_local,
        reason,
        detail,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wsd::transfer;

    #[test]
    fn xml_escape_escapes_all_five_xml_entities() {
        assert_eq!(
            xml_escape(r#"<tag attr="a&b" note='x>y'>"#),
            "&lt;tag attr=&quot;a&amp;b&quot; note=&apos;x&gt;y&apos;&gt;"
        );
        assert_eq!(xml_escape("plain text 123"), "plain text 123");
    }

    #[test]
    fn create_request_builds_valid_soap12_with_ws_addressing() {
        let xml = create_request(transfer::ACTION_GET, "urn:uuid:device-1", None, None, &[]);
        let doc = roxmltree::Document::parse(&xml).unwrap();

        assert_eq!(header_action(&doc).as_deref(), Some(transfer::ACTION_GET));
        assert!(header_message_id(&doc).unwrap().starts_with("urn:uuid:"));
        assert!(body_element(&doc).is_ok());
    }

    #[test]
    fn check_fault_extracts_code_subcode_and_reason() {
        let fault_xml = r#"
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:myscan="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <s:Body>
                <s:Fault>
                  <s:Code>
                    <s:Value>s:Sender</s:Value>
                    <s:Subcode><s:Value>myscan:ClientErrorNoImagesAvailable</s:Value></s:Subcode>
                  </s:Code>
                  <s:Reason>
                    <s:Text xml:lang="en">No paper in ADF</s:Text>
                  </s:Reason>
                  <s:Detail><myscan:Info>Feeder empty</myscan:Info></s:Detail>
                </s:Fault>
              </s:Body>
            </s:Envelope>
        "#;
        let doc = roxmltree::Document::parse(fault_xml).unwrap();
        let err = check_fault(&doc).unwrap_err();

        assert_eq!(err.code.as_deref(), Some("s:Sender"));
        assert_eq!(
            err.subcode.as_deref(),
            Some("myscan:ClientErrorNoImagesAvailable")
        );
        assert_eq!(
            err.subcode_namespace.as_deref(),
            Some(crate::wsd::scan::NS)
        );
        assert_eq!(err.subcode_local(), Some("ClientErrorNoImagesAvailable"));
        assert!(err.has_subcode(crate::wsd::scan::NS, "ClientErrorNoImagesAvailable"));
        assert_eq!(err.reason.as_deref(), Some("No paper in ADF"));
        assert_eq!(err.detail.as_deref(), Some("Feeder empty"));
        assert!(err.to_string().contains("No paper in ADF"));
    }
}
