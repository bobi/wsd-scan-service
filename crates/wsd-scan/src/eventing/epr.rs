use std::collections::HashMap;

use crate::soap::{child_text, find_child, xml_escape};
use crate::wsd::{eventing, wsa};

pub(crate) fn extract_wse_identifier(manager: roxmltree::Node<'_, '_>) -> Option<String> {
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
pub(crate) fn serialize_epr_reference_headers(epr: roxmltree::Node<'_, '_>) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soap::{body_element, create_request};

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
}
