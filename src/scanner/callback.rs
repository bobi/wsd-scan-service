use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use tracing::{debug, trace, warn};

use crate::models::{ScanJobStarter, SubscriptionEndHandler};
use crate::soap::mtom::parse_soap_response;
use crate::soap::{
    body_element, child_text, create_soap_fault, find_child, header_action, header_element,
    header_message_id,
};
use crate::wsd::{eventing, scan, soap, wsa};

#[derive(Clone)]
struct CallbackState {
    job_starter: Arc<dyn ScanJobStarter>,
    subscription_end_handler: Arc<dyn SubscriptionEndHandler>,
}

pub fn build_callback_router(
    endpoint_path: &str,
    job_starter: Arc<dyn ScanJobStarter>,
    subscription_end_handler: Arc<dyn SubscriptionEndHandler>,
) -> Router {
    let state = CallbackState {
        job_starter,
        subscription_end_handler,
    };
    Router::new()
        .route(endpoint_path, post(handle_http_callback))
        .with_state(state)
}

async fn handle_http_callback(
    State(state): State<CallbackState>,
    headers: HeaderMap,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let remote_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    handle_callback_payload(
        &body,
        content_type,
        remote_ip,
        state.job_starter.as_ref(),
        &state.subscription_end_handler,
    )
}

fn is_supported_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return true;
    };
    let media = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media.is_empty()
        || media == soap::MEDIA_TYPE
        || media.starts_with("multipart/")
        || media == "application/xml"
        || media == "text/xml"
}

fn soap_fault_response(
    status: StatusCode,
    code: &str,
    subcode: Option<&str>,
    reason: &str,
    relates_to: Option<&str>,
    not_understood: Option<(Option<&str>, &str)>,
) -> Response {
    let xml = create_soap_fault(code, subcode, reason, relates_to, not_understood);
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/soap+xml; charset=utf-8"),
        )],
        xml,
    )
        .into_response()
}

fn is_understood_header(ns: Option<&str>, local: &str) -> bool {
    match ns {
        Some(wsa::NS) => matches!(
            local,
            "Action" | "To" | "MessageID" | "ReplyTo" | "RelatesTo" | "From" | "FaultTo"
        ),
        Some(eventing::NS) => local == "Identifier",
        _ => false,
    }
}

fn handle_callback_payload(
    payload: &[u8],
    content_type: Option<&str>,
    remote_ip: Option<IpAddr>,
    job_starter: &dyn ScanJobStarter,
    subscription_end_handler: &Arc<dyn SubscriptionEndHandler>,
) -> Response {
    if !is_supported_content_type(content_type) {
        warn!(?content_type, "Unsupported Content-Type in SOAP callback");
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }

    if payload.is_empty() {
        return soap_fault_response(
            StatusCode::BAD_REQUEST,
            "s:Sender",
            None,
            "Empty SOAP request body",
            None,
            None,
        );
    }

    let parsed = match parse_soap_response(payload, content_type) {
        Ok(p) => p,
        Err(err) => {
            warn!(error = %err, "Invalid SOAP callback payload");
            return soap_fault_response(
                StatusCode::BAD_REQUEST,
                "s:Sender",
                None,
                "Malformed SOAP XML",
                None,
                None,
            );
        }
    };

    trace!(xml = %parsed.envelope_xml, "Incoming SOAP callback");

    let doc = match roxmltree::Document::parse(&parsed.envelope_xml) {
        Ok(d) => d,
        Err(err) => {
            warn!(error = %err, "Invalid XML in SOAP callback");
            return soap_fault_response(
                StatusCode::BAD_REQUEST,
                "s:Sender",
                None,
                "Malformed SOAP XML",
                None,
                None,
            );
        }
    };

    let relates_to = header_message_id(&doc);

    // DPWS R2024: Check VersionMismatch -> MustUnderstand -> Sender in that order.
    let root = doc.root_element();
    if root.tag_name().name() != "Envelope" || root.tag_name().namespace() != Some(soap::NS) {
        warn!(
            root_ns = ?root.tag_name().namespace(),
            root_name = root.tag_name().name(),
            "SOAP callback envelope version mismatch"
        );
        return soap_fault_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "s:VersionMismatch",
            None,
            "SOAP 1.2 Envelope required",
            relates_to.as_deref(),
            None,
        );
    }

    if let Some(header_node) = header_element(&doc) {
        for child in header_node.children().filter(|n| n.is_element()) {
            let must_understand = child
                .attribute((soap::NS, "mustUnderstand"))
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            if must_understand
                && !is_understood_header(child.tag_name().namespace(), child.tag_name().name())
            {
                warn!(
                    ns = ?child.tag_name().namespace(),
                    name = child.tag_name().name(),
                    "Unrecognized mustUnderstand SOAP header in callback"
                );
                return soap_fault_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "s:MustUnderstand",
                    None,
                    "Unrecognized mandatory SOAP header",
                    relates_to.as_deref(),
                    Some((child.tag_name().namespace(), child.tag_name().name())),
                );
            }
        }

        // DPWS R0031: ReplyTo address on HTTP requests must be anonymous if present.
        if let Some(reply_addr) = find_child(header_node, wsa::NS, "ReplyTo")
            .and_then(|r| child_text(r, wsa::NS, "Address"))
            && reply_addr != wsa::ANONYMOUS
        {
            warn!(%reply_addr, "Non-anonymous wsa:ReplyTo in SOAP callback");
            return soap_fault_response(
                StatusCode::BAD_REQUEST,
                "s:Sender",
                Some("a:InvalidMessageInformationHeader"),
                "wsa:ReplyTo Address must be anonymous",
                relates_to.as_deref(),
                None,
            );
        }
    }

    let Some(action) = header_action(&doc) else {
        warn!("SOAP callback is missing wsa:Action header");
        return soap_fault_response(
            StatusCode::BAD_REQUEST,
            "s:Sender",
            Some("a:MessageInformationHeaderRequired"),
            "Missing wsa:Action header",
            relates_to.as_deref(),
            None,
        );
    };

    let client_sub_id = header_element(&doc).and_then(|h| child_text(h, eventing::NS, "Identifier"));
    let remote_address = remote_ip.map(|ip| normalize_ip(ip).to_string());

    if action == scan::callback::SCAN_AVAILABLE {
        if client_sub_id.is_none() && remote_address.is_none() {
            warn!("Neither wse:Identifier nor remote IP available for ScanAvailableEvent");
            return soap_fault_response(
                StatusCode::BAD_REQUEST,
                "s:Sender",
                None,
                "Remote endpoint not found",
                relates_to.as_deref(),
                None,
            );
        }

        let Ok(body) = body_element(&doc) else {
            return soap_fault_response(
                StatusCode::BAD_REQUEST,
                "s:Sender",
                None,
                "Missing SOAP Body",
                relates_to.as_deref(),
                None,
            );
        };
        let scan_event = find_child(body, scan::NS, "ScanAvailableEvent");
        let client_context = scan_event.and_then(|e| child_text(e, scan::NS, "ClientContext"));
        let scan_identifier = scan_event.and_then(|e| child_text(e, scan::NS, "ScanIdentifier"));
        let input_source = scan_event.and_then(|e| child_text(e, scan::NS, "InputSource"));

        let (Some(client_context), Some(scan_identifier)) = (client_context, scan_identifier) else {
            warn!("ScanAvailableEvent is missing ClientContext or ScanIdentifier");
            return soap_fault_response(
                StatusCode::BAD_REQUEST,
                "s:Sender",
                None,
                "Missing ClientContext or ScanIdentifier",
                relates_to.as_deref(),
                None,
            );
        };

        job_starter.start_new_job(
            remote_address,
            client_sub_id,
            client_context,
            scan_identifier,
            input_source,
        );

        // Per WSDScanService Appendix A and DPWS R0030, ScanAvailableEvent is a one-way notification.
        return StatusCode::ACCEPTED.into_response();
    }

    if action == eventing::ACTION_SUBSCRIPTION_END {
        let sub_end = body_element(&doc)
            .ok()
            .and_then(|body| find_child(body, eventing::NS, "SubscriptionEnd"));

        let subscription_id = sub_end
            .and_then(|se| find_child(se, eventing::NS, "SubscriptionManager"))
            .and_then(|mgr| {
                find_child(mgr, wsa::NS, "ReferenceParameters")
                    .and_then(|rp| child_text(rp, eventing::NS, "Identifier"))
                    .or_else(|| {
                        find_child(mgr, wsa::NS, "ReferenceProperties")
                            .and_then(|rp| child_text(rp, eventing::NS, "Identifier"))
                    })
            });
        let status = sub_end.and_then(|se| child_text(se, eventing::NS, "Status"));
        let reason = sub_end.and_then(|se| child_text(se, eventing::NS, "Reason"));

        let handler = Arc::clone(subscription_end_handler);
        tokio::spawn(async move {
            handler
                .handle_subscription_end(
                    remote_address,
                    client_sub_id,
                    subscription_id,
                    status,
                    reason,
                )
                .await;
        });

        return StatusCode::ACCEPTED.into_response();
    }

    if scan::callback::ONE_WAY.contains(&action.as_str()) {
        debug!(%action, "Acknowledged one-way callback event");
        return StatusCode::ACCEPTED.into_response();
    }

    warn!(%action, "Unsupported SOAP callback action");
    soap_fault_response(
        StatusCode::BAD_REQUEST,
        "s:Sender",
        Some("a:ActionNotSupported"),
        &format!("Unsupported action: {action}"),
        relates_to.as_deref(),
        None,
    )
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::soap::check_fault;

    type RecordedJob = (Option<String>, Option<String>, String, String, Option<String>);

    #[derive(Default)]
    struct RecordingStarter {
        started: Mutex<Vec<RecordedJob>>,
    }

    impl ScanJobStarter for RecordingStarter {
        fn start_new_job(
            &self,
            device_address: Option<String>,
            client_subscription_id: Option<String>,
            client_context: String,
            scan_identifier: String,
            input_source: Option<String>,
        ) {
            self.started.lock().unwrap().push((
                device_address,
                client_subscription_id,
                client_context,
                scan_identifier,
                input_source,
            ));
        }
    }

    type RecordedSubscriptionEnd = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );

    #[derive(Default)]
    struct RecordingSubEndHandler {
        events: Mutex<Vec<RecordedSubscriptionEnd>>,
    }

    #[async_trait::async_trait]
    impl SubscriptionEndHandler for RecordingSubEndHandler {
        async fn handle_subscription_end(
            &self,
            device_address: Option<String>,
            client_subscription_id: Option<String>,
            subscription_id: Option<String>,
            status: Option<String>,
            reason: Option<String>,
        ) {
            self.events.lock().unwrap().push((
                device_address,
                client_subscription_id,
                subscription_id,
                status,
                reason,
            ));
        }
    }

    #[tokio::test]
    async fn callback_handles_canon_scan_available_one_way_and_malformed() {
        let canon_event = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <env:Header>
                <wsa:MessageID>urn:uuid:0e597f4c-49ef-11f0-8a39-f80d6068849b</wsa:MessageID>
                <wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/scan/ScanAvailableEvent</wsa:Action>
                <wsa:To>http://192.168.8.175:5000/wsd/scan</wsa:To>
                <wse:Identifier>urn:uuid:974c545b-55f5-4929-b413-2cda327ef874</wse:Identifier>
              </env:Header>
              <env:Body>
                <wscn:ScanAvailableEvent>
                  <wscn:ClientContext>Scan</wscn:ClientContext>
                  <wscn:ScanIdentifier>Scan to OMC</wscn:ScanIdentifier>
                </wscn:ScanAvailableEvent>
              </env:Body>
            </env:Envelope>
        "#;

        let starter = RecordingStarter::default();
        let sub_end_recorder = Arc::new(RecordingSubEndHandler::default());
        let sub_end_handler: Arc<dyn SubscriptionEndHandler> = sub_end_recorder.clone();
        let mapped_ip: IpAddr = "::ffff:192.168.8.166".parse().unwrap();
        let soap_ct = Some("application/soap+xml; charset=utf-8");

        let resp = handle_callback_payload(
            canon_event.as_bytes(),
            soap_ct,
            Some(mapped_ip),
            &starter,
            &sub_end_handler,
        );
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .unwrap();
        assert!(body.is_empty());

        {
            let recorded = starter.started.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].0.as_deref(), Some("192.168.8.166"));
            assert_eq!(
                recorded[0].1.as_deref(),
                Some("urn:uuid:974c545b-55f5-4929-b413-2cda327ef874")
            );
            assert_eq!(recorded[0].2, "Scan");
            assert_eq!(recorded[0].3, "Scan to OMC");
            assert_eq!(recorded[0].4, None);
        }

        let one_way = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">
              <env:Header>
                <wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/scan/ScannerStatusSummaryEvent</wsa:Action>
              </env:Header>
              <env:Body />
            </env:Envelope>
        "#;
        let resp = handle_callback_payload(
            one_way.as_bytes(),
            soap_ct,
            Some(mapped_ip),
            &starter,
            &sub_end_handler,
        );
        assert_eq!(resp.status(), StatusCode::ACCEPTED);

        let cleared = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">
              <env:Header>
                <wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/scan/ScannerStatusConditionClearedEvent</wsa:Action>
              </env:Header>
              <env:Body />
            </env:Envelope>
        "#;
        let resp = handle_callback_payload(
            cleared.as_bytes(),
            soap_ct,
            Some(mapped_ip),
            &starter,
            &sub_end_handler,
        );
        assert_eq!(resp.status(), StatusCode::ACCEPTED);

        let sub_end = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2004/08/eventing/SubscriptionEnd</wsa:Action>
                <wse:Identifier>urn:uuid:client-sub-99</wse:Identifier>
              </env:Header>
              <env:Body>
                <wse:SubscriptionEnd>
                  <wse:SubscriptionManager>
                    <wsa:Address>http://192.168.8.166/wsd/scan</wsa:Address>
                    <wsa:ReferenceParameters>
                      <wse:Identifier>urn:uuid:server-sub-99</wse:Identifier>
                    </wsa:ReferenceParameters>
                  </wse:SubscriptionManager>
                  <wse:Status>http://schemas.xmlsoap.org/ws/2004/08/eventing/SourceShuttingDown</wse:Status>
                  <wse:Reason xml:lang="en">Scanner power off</wse:Reason>
                </wse:SubscriptionEnd>
              </env:Body>
            </env:Envelope>
        "#;
        let resp = handle_callback_payload(
            sub_end.as_bytes(),
            soap_ct,
            Some(mapped_ip),
            &starter,
            &sub_end_handler,
        );
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        tokio::task::yield_now().await;
        {
            let events = sub_end_recorder.events.lock().unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].0.as_deref(), Some("192.168.8.166"));
            assert_eq!(events[0].1.as_deref(), Some("urn:uuid:client-sub-99"));
            assert_eq!(events[0].2.as_deref(), Some("urn:uuid:server-sub-99"));
            assert_eq!(events[0].3.as_deref(), Some(eventing::STATUS_SOURCE_SHUTTING_DOWN));
            assert_eq!(events[0].4.as_deref(), Some("Scanner power off"));
        }

        // Unsupported Content-Type -> 415
        let bad_ct = handle_callback_payload(
            canon_event.as_bytes(),
            Some("application/json"),
            Some(mapped_ip),
            &starter,
            &sub_end_handler,
        );
        assert_eq!(bad_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // SOAP 1.1 Envelope -> 500 VersionMismatch SOAP Fault
        let soap11 = r#"<env:Envelope xmlns:env="http://schemas.xmlsoap.org/soap/envelope/"><env:Body /></env:Envelope>"#;
        let resp = handle_callback_payload(
            soap11.as_bytes(),
            soap_ct,
            Some(mapped_ip),
            &starter,
            &sub_end_handler,
        );
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
        let doc = roxmltree::Document::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
        let fault = check_fault(&doc).unwrap_err();
        assert_eq!(fault.code.as_deref(), Some("s:VersionMismatch"));

        // Unknown mustUnderstand header -> 500 MustUnderstand SOAP Fault with NotUnderstood
        let must_understand = r#"
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                        xmlns:ext="http://example.org/ext">
              <s:Header>
                <ext:RequireMe s:mustUnderstand="1" />
                <wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/scan/JobStatusEvent</wsa:Action>
              </s:Header>
              <s:Body />
            </s:Envelope>
        "#;
        let resp = handle_callback_payload(
            must_understand.as_bytes(),
            soap_ct,
            Some(mapped_ip),
            &starter,
            &sub_end_handler,
        );
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
        let body_str = std::str::from_utf8(&bytes).unwrap();
        let doc = roxmltree::Document::parse(body_str).unwrap();
        assert_eq!(check_fault(&doc).unwrap_err().code.as_deref(), Some("s:MustUnderstand"));
        assert!(body_str.contains("NotUnderstood"));

        // Non-anonymous ReplyTo -> 400 InvalidMessageInformationHeader
        let bad_reply_to = r#"
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                        xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">
              <s:Header>
                <wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/scan/JobStatusEvent</wsa:Action>
                <wsa:ReplyTo><wsa:Address>http://192.168.1.99/other</wsa:Address></wsa:ReplyTo>
              </s:Header>
              <s:Body />
            </s:Envelope>
        "#;
        let resp = handle_callback_payload(
            bad_reply_to.as_bytes(),
            soap_ct,
            Some(mapped_ip),
            &starter,
            &sub_end_handler,
        );
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
        let doc = roxmltree::Document::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(
            check_fault(&doc).unwrap_err().subcode_local(),
            Some("InvalidMessageInformationHeader")
        );

        // Malformed XML -> 400 SOAP Fault
        let bad = handle_callback_payload(
            b"not-xml",
            soap_ct,
            Some(mapped_ip),
            &starter,
            &sub_end_handler,
        );
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(bad.into_body(), 1024 * 64).await.unwrap();
        let doc = roxmltree::Document::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(check_fault(&doc).unwrap_err().code.as_deref(), Some("s:Sender"));
    }
}
