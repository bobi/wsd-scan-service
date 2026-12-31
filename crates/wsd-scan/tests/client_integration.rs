use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::post;
use chrono::Utc;
use tempfile::tempdir;
use tokio::net::TcpListener;

use wsd_scan::soap::{
    SoapFaultError, body_element, create_request, find_child, header_action,
};
use wsd_scan::wsd::{eventing, scan, soap, transfer, wsa};
use wsd_scan::{
    EventingConfig, InputSource, RetrievedImage, RetrievedImageBytes, ScanDestination, ScanTicket,
    SoapHttpClient, SubscriptionEventType, WsdClient,
};

const CANON_MF220_METADATA: &str = r#"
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

#[tokio::test]
async fn soap_http_client_handles_fault_empty_and_http_errors() {
    let app = Router::new()
        .route(
            "/fault",
            post(|| async {
                let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>Scanner busy</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#;
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [(header::CONTENT_TYPE, HeaderValue::from_static(soap::MEDIA_TYPE))],
                    xml,
                )
                    .into_response()
            }),
        )
        .route("/empty", post(|| async { StatusCode::ACCEPTED }))
        .route(
            "/badgateway",
            post(|| async { (StatusCode::BAD_GATEWAY, "<html>502</html>") }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = SoapHttpClient::new().unwrap();
    let req = create_request("urn:test", &format!("http://{addr}/fault"), None, None, &[]);

    let err = client
        .send(&format!("http://{addr}/fault"), "urn:test", &req, None, false)
        .await
        .unwrap_err();
    let fault = err
        .downcast_ref::<SoapFaultError>()
        .expect("expected SoapFaultError");
    assert_eq!(fault.reason.as_deref(), Some("Scanner busy"));

    let empty_resp = client
        .send(&format!("http://{addr}/empty"), "urn:test", &req, None, true)
        .await
        .unwrap();
    assert!(empty_resp.envelope_xml.contains("Envelope"));

    let http_err = client
        .send(&format!("http://{addr}/badgateway"), "urn:test", &req, None, false)
        .await
        .unwrap_err();
    assert!(http_err.to_string().contains("502"));
}

#[tokio::test]
async fn ws_transfer_eventing_and_scan_clients_http_roundtrip() {
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured_ref = Arc::clone(&captured);

    let jpeg_payload = vec![0xFFu8, 0xD8, 0xFF, 0xE0, 0x11, 0x22, 0xFF, 0xD9];
    let jpeg_for_route = jpeg_payload.clone();

    let app = Router::new().route(
        "/wsd",
        post(move |body: Bytes| {
            let captured_ref = Arc::clone(&captured_ref);
            let jpeg = jpeg_for_route.clone();
            async move {
                let req_xml = String::from_utf8(body.to_vec()).unwrap();
                captured_ref.lock().unwrap().push(req_xml.clone());
                let doc = roxmltree::Document::parse(&req_xml).unwrap();
                let action = header_action(&doc).unwrap();

                match action.as_str() {
                    transfer::ACTION_GET => (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, HeaderValue::from_static(soap::MEDIA_TYPE))],
                        CANON_MF220_METADATA,
                    )
                        .into_response(),
                    eventing::ACTION_SUBSCRIBE => (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, HeaderValue::from_static(soap::MEDIA_TYPE))],
                        r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                         xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                                         xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                                         xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                             <env:Body>
                               <wse:SubscribeResponse>
                                 <wse:SubscriptionManager>
                                   <wsa:Address></wsa:Address>
                                   <wsa:ReferenceParameters>
                                     <wse:Identifier>urn:uuid:sub-123</wse:Identifier>
                                   </wsa:ReferenceParameters>
                                 </wse:SubscriptionManager>
                                 <wse:Expires>PT1H</wse:Expires>
                                 <wscn:DestinationResponses>
                                   <wscn:DestinationResponse>
                                     <wscn:ClientContext>profile-300</wscn:ClientContext>
                                     <wscn:DestinationToken>1:1:profile-300</wscn:DestinationToken>
                                   </wscn:DestinationResponse>
                                 </wscn:DestinationResponses>
                               </wse:SubscribeResponse>
                             </env:Body>
                           </env:Envelope>"#,
                    )
                        .into_response(),
                    eventing::ACTION_RENEW => (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, HeaderValue::from_static(soap::MEDIA_TYPE))],
                        r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                         xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing">
                             <env:Body><wse:RenewResponse><wse:Expires>PT30M</wse:Expires></wse:RenewResponse></env:Body>
                           </env:Envelope>"#,
                    )
                        .into_response(),
                    eventing::ACTION_UNSUBSCRIBE | scan::action::CANCEL_JOB => {
                        StatusCode::OK.into_response()
                    }
                    scan::action::CREATE_JOB => (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, HeaderValue::from_static(soap::MEDIA_TYPE))],
                        r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                         xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                             <env:Body>
                               <wscn:CreateScanJobResponse>
                                 <wscn:JobId>123</wscn:JobId>
                                 <wscn:JobToken>tok-abc</wscn:JobToken>
                                 <wscn:DocumentFinalParameters>
                                   <wscn:ImagesToTransfer>2</wscn:ImagesToTransfer>
                                 </wscn:DocumentFinalParameters>
                               </wscn:CreateScanJobResponse>
                             </env:Body>
                           </env:Envelope>"#,
                    )
                        .into_response(),
                    _ => {
                        let boundary = "----WSD-MTOM-BOUNDARY";
                        let soap_part = r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                         xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                                                         xmlns:xop="http://www.w3.org/2004/08/xop/include">
                                             <env:Body>
                                               <wscn:RetrieveImageResponse>
                                                 <wscn:ScanData><xop:Include href="cid:scan-image-1" /></wscn:ScanData>
                                               </wscn:RetrieveImageResponse>
                                             </env:Body>
                                           </env:Envelope>"#;
                        let mut body = Vec::new();
                        body.extend_from_slice(
                            format!("--{boundary}\r\nContent-Type: application/xop+xml\r\nContent-ID: <soap>\r\n\r\n").as_bytes(),
                        );
                        body.extend_from_slice(soap_part.as_bytes());
                        body.extend_from_slice(
                            format!("\r\n--{boundary}\r\nContent-Type: image/jpeg\r\nContent-ID: <scan-image-1>\r\n\r\n").as_bytes(),
                        );
                        body.extend_from_slice(&jpeg);
                        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

                        let ct = format!(
                            "multipart/related; boundary=\"{boundary}\"; type=\"application/xop+xml\"; start=\"<soap>\""
                        );
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, HeaderValue::from_str(&ct).unwrap())],
                            body,
                        )
                            .into_response()
                    }
                }
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/wsd", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let eventing_cfg = EventingConfig::from_host_port_path(
        "192.168.8.175",
        5000,
        "/wsd/scan",
        Duration::from_secs(3600),
    );
    let client = WsdClient::new(eventing_cfg, Duration::from_secs(30)).unwrap();

    let meta = client
        .get_scan_device_metadata("urn:uuid:canon-1", &url)
        .await
        .unwrap();
    assert_eq!(meta.model_name, "Canon MF220 Series");

    let before = Utc::now();
    let sub = client
        .subscribe(
            &url,
            SubscriptionEventType::ScanAvailableEvent,
            &[ScanDestination {
                id: "profile-300".to_string(),
                display_name: "Scan 300".to_string(),
            }],
        )
        .await
        .unwrap();
    assert_eq!(sub.identifier, "urn:uuid:sub-123");
    assert_eq!(sub.destination_tokens["profile-300"], "1:1:profile-300");
    assert!(sub.expires > before + chrono::Duration::minutes(55));

    let renewed = client.renew_subscription(&sub).await.unwrap();
    assert!(renewed > before + chrono::Duration::minutes(25));
    client.unsubscribe(&sub).await.unwrap();

    let job = client
        .create_scan_job(
            &url,
            "scan-id",
            "dest-tok",
            &ScanTicket {
                resolution: 600,
                input_source: Some(InputSource::Platen),
                ..ScanTicket::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(job.job_id, 123);
    assert_eq!(job.job_token, "tok-abc");
    assert_eq!(job.images_to_transfer, 2);

    // Verify CreateScanJob XSD element sequence
    let create_req_xml = captured
        .lock()
        .unwrap()
        .iter()
        .find(|x| x.contains("CreateScanJobRequest"))
        .unwrap()
        .clone();
    let doc = roxmltree::Document::parse(&create_req_xml).unwrap();
    let create_req_node =
        find_child(body_element(&doc).unwrap(), scan::NS, "CreateScanJobRequest").unwrap();
    let scan_ticket_node = find_child(create_req_node, scan::NS, "ScanTicket").unwrap();
    let job_desc = find_child(scan_ticket_node, scan::NS, "JobDescription").unwrap();
    let job_desc_children: Vec<&str> = job_desc
        .children()
        .filter(|n| n.is_element())
        .map(|n| n.tag_name().name())
        .collect();
    assert_eq!(job_desc_children, vec!["JobName", "JobOriginatingUserName"]);

    let doc_params = find_child(scan_ticket_node, scan::NS, "DocumentParameters").unwrap();
    let child_names: Vec<&str> = doc_params
        .children()
        .filter(|n| n.is_element())
        .map(|n| n.tag_name().name())
        .collect();
    assert_eq!(
        child_names,
        vec![
            "Format",
            "CompressionQualityFactor",
            "ImagesToTransfer",
            "InputSource",
            "ContentType",
            "InputSize",
            "MediaSides",
        ]
    );

    // Verify Renew sent wse:Identifier header
    let renew_req_xml = captured
        .lock()
        .unwrap()
        .iter()
        .find(|x| x.contains("wse:Renew"))
        .unwrap()
        .clone();
    let rdoc = roxmltree::Document::parse(&renew_req_xml).unwrap();
    let rheader = find_child(rdoc.root_element(), soap::NS, "Header").unwrap();
    assert_eq!(
        find_child(rheader, eventing::NS, "Identifier").and_then(|n| n.text()),
        Some("urn:uuid:sub-123")
    );

    // Verify Get sent wsa:To = device_id
    let get_req_xml = captured.lock().unwrap()[0].clone();
    let gdoc = roxmltree::Document::parse(&get_req_xml).unwrap();
    let gheader = find_child(gdoc.root_element(), soap::NS, "Header").unwrap();
    assert_eq!(
        find_child(gheader, wsa::NS, "To").and_then(|n| n.text()),
        Some("urn:uuid:canon-1")
    );

    // RetrieveImage via in-memory bytes API
    let RetrievedImageBytes::Bytes(mem_bytes) = client
        .retrieve_image_bytes(&url, &job)
        .await
        .unwrap()
    else {
        panic!("expected image bytes");
    };
    assert_eq!(mem_bytes, jpeg_payload);

    // RetrieveImage via file API (to temp dir & explicit target path)
    let tmp = tempdir().unwrap();
    let RetrievedImage::File(img_path) = client
        .retrieve_image_to_temp(&url, &job, tmp.path())
        .await
        .unwrap()
    else {
        panic!("expected image file");
    };
    assert_eq!(std::fs::read(&img_path).unwrap(), jpeg_payload);

    let explicit_target = tmp.path().join("explicit.jpg");
    let RetrievedImage::File(saved_target) = client
        .retrieve_image_to_file(&url, &job, &explicit_target)
        .await
        .unwrap()
    else {
        panic!("expected explicit image file");
    };
    assert_eq!(saved_target, explicit_target);
    assert_eq!(std::fs::read(&saved_target).unwrap(), jpeg_payload);

    // Verify RetrieveImageRequest includes required DocumentDescription/DocumentName
    let retrieve_req_xml = captured
        .lock()
        .unwrap()
        .iter()
        .find(|x| x.contains("RetrieveImageRequest"))
        .unwrap()
        .clone();
    let ret_doc = roxmltree::Document::parse(&retrieve_req_xml).unwrap();
    let ret_req =
        find_child(body_element(&ret_doc).unwrap(), scan::NS, "RetrieveImageRequest").unwrap();
    let ret_children: Vec<&str> = ret_req
        .children()
        .filter(|n| n.is_element())
        .map(|n| n.tag_name().name())
        .collect();
    assert_eq!(ret_children, vec!["JobId", "JobToken", "DocumentDescription"]);
    let doc_name = find_child(ret_req, scan::NS, "DocumentDescription")
        .and_then(|d| find_child(d, scan::NS, "DocumentName"))
        .and_then(|n| n.text());
    assert_eq!(doc_name, Some("Scan-123-1.jpg"));

    client.cancel_scan_job(&url, &job).await.unwrap();
}

#[cfg(feature = "discovery")]
#[tokio::test]
async fn wsd_udp_socket_sends_receives_and_releases_port_on_drop() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::net::UdpSocket;
    use wsd_scan::discovery::WsdUdpSocket;

    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.local_addr().unwrap();

    let raw_sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sender_port = raw_sender.local_addr().unwrap().port();
    let sender = WsdUdpSocket::from_socket(raw_sender, recv_addr);

    sender.send(b"hello-wsd").await.unwrap();

    let mut buf = [0u8; 64];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..len], b"hello-wsd");

    drop(sender);
    let rebound = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), sender_port))
        .await
        .unwrap();
    assert_eq!(rebound.local_addr().unwrap().port(), sender_port);
}
