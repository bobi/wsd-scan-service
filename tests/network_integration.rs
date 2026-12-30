use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::post;
use chrono::Utc;
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;

use wsd_scan_service::config::{
    AppConfig, ConverterConfig, DiscoveryConfig, MfnpClientConfig, MfnpConfig, SaneConfig,
    ScanProfile, WsdConfig,
};
use wsd_scan_service::discovery::WsdUdpSocket;
use wsd_scan_service::host::device_manager::DeviceManager;
use wsd_scan_service::host::removal_tracker::DeviceRemovalTracker;
use wsd_scan_service::host::repository::DeviceRepository;
use wsd_scan_service::host::scan_job_manager::ScanJobManager;
use wsd_scan_service::host::subscription_renew::SubscriptionRenewService;
use wsd_scan_service::mfnp::{
    MFNP_CMD_BUTTON, MFNP_CMD_DISCOVER, MFNP_EVENT_TYPE_SCAN, MFNP_STATUS_BUSY, MFNP_STATUS_BUTTON,
    MFNP_STATUS_OK, MFNP_SUBCMD_ACK, MFNP_SUBCMD_POLL, MFNP_SUBCMD_REGISTER,
    MFNP_SUBCMD_UNREGISTER, MFNP_TYPE_RESP, encode_header, run_mfnp,
};
use wsd_scan_service::models::{
    AppSequence, DeviceHandler, DirectScanJobStarter, InputSource, RetrievedImage, ScanDestination,
    ScanExecutor, ScanJobStarter, ScanTicket, SubscriptionEndHandler, SubscriptionEventType,
};
use wsd_scan_service::scanner::callback::build_callback_router;
use wsd_scan_service::scanner::converter::ImageConverterService;
use wsd_scan_service::scanner::sane::SaneScanner;
use wsd_scan_service::scanner::ws_eventing::WsEventingClient;
use wsd_scan_service::scanner::ws_scan::WsScanClient;
use wsd_scan_service::scanner::ws_transfer::WsTransferClient;
use wsd_scan_service::scanner::{SaneScannerBackend, WsScanner};
use wsd_scan_service::soap::client::SoapHttpClient;
use wsd_scan_service::soap::{
    SoapFaultError, body_element, check_fault, child_text, create_request, find_child,
    header_action, header_element,
};
use wsd_scan_service::wsd::{eventing, scan, soap, transfer, wsa};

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

    let soap = SoapHttpClient::new().unwrap();
    let transfer = WsTransferClient::new(soap.clone());
    let meta = transfer
        .get_scan_device_metadata("urn:uuid:canon-1", &url)
        .await
        .unwrap();
    assert_eq!(meta.model_name, "Canon MF220 Series");

    let svc_cfg = AppConfig {
        ip: "192.168.8.175".to_string(),
        port: 5000,
        output_dir: std::env::temp_dir().to_string_lossy().into_owned(),
        endpoint: "/wsd/scan".to_string(),
        profiles: vec![],
        subscription_ttl: 3600,
        removal_grace_ms: 1000,
        renew_check_interval: 10,
        renew_threshold: 60,
        sane: None,
        wsd: Some(WsdConfig {
            enabled: true,
            timeout: 30,
            converters: HashMap::new(),
        }),
        mfnp: None,
        discovery: DiscoveryConfig::default(),
    };

    let eventing = WsEventingClient::new(soap.clone(), Arc::new(svc_cfg.clone()));
    let before = Utc::now();
    let sub = eventing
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

    let renewed = eventing.renew(&sub).await.unwrap();
    assert!(renewed > before + chrono::Duration::minutes(25));
    eventing.unsubscribe(&sub).await.unwrap();

    let scan_client = WsScanClient::new(soap, svc_cfg.wsd.as_ref());
    let job = scan_client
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

    // RetrieveImage via MTOM
    let RetrievedImage::File(img_path) = scan_client.retrieve_image(&url, &job).await.unwrap()
    else {
        panic!("expected image file");
    };
    let disk_bytes = std::fs::read(&img_path).unwrap();
    let _ = std::fs::remove_file(&img_path);
    assert_eq!(disk_bytes, jpeg_payload);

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

    scan_client.cancel_scan_job(&url, &job).await.unwrap();
}

#[tokio::test]
async fn wsd_udp_socket_sends_receives_and_releases_port_on_drop() {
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

fn mex_metadata_xml(scan_url: &str) -> String {
    format!(
        r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
              xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
              xmlns:devprof="http://schemas.xmlsoap.org/ws/2006/02/devprof"
              xmlns:mex="http://schemas.xmlsoap.org/ws/2004/09/mex"
              xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
  <env:Body>
    <mex:Metadata>
      <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice">
        <devprof:ThisDevice><devprof:SerialNumber>SN-E2E-1</devprof:SerialNumber></devprof:ThisDevice>
      </mex:MetadataSection>
      <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel">
        <devprof:ThisModel><devprof:ModelName>Canon MF220 Series</devprof:ModelName></devprof:ThisModel>
      </mex:MetadataSection>
      <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship">
        <devprof:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host">
          <devprof:Hosted>
            <wsa:EndpointReference><wsa:Address>{scan_url}</wsa:Address></wsa:EndpointReference>
            <devprof:Types>wscn:ScannerServiceType</devprof:Types>
          </devprof:Hosted>
        </devprof:Relationship>
      </mex:MetadataSection>
    </mex:Metadata>
  </env:Body>
</env:Envelope>"#
    )
}

fn canon_mtom_image_response(boundary: &str, cid: &str, image_bytes: &[u8]) -> axum::response::Response {
    let soap_part = format!(
        r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                         xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                         xmlns:xop="http://www.w3.org/2004/08/xop/include">
             <env:Body>
               <wscn:RetrieveImageResponse>
                 <wscn:ScanData><xop:Include href="cid:{cid}" /></wscn:ScanData>
               </wscn:RetrieveImageResponse>
             </env:Body>
           </env:Envelope>"#
    );
    let mut body = Vec::new();
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Type: application/xop+xml; charset=utf-8\r\nContent-ID: <SoapEnvelopePart@>\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(soap_part.as_bytes());
    body.extend_from_slice(
        format!("\r\n--{boundary}\r\nContent-Type: image/jpeg\r\nContent-ID: <{cid}>\r\n\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(image_bytes);
    // Reproduce Canon MF220 quirk: closing boundary immediately after binary payload without \r\n
    body.extend_from_slice(format!("--{boundary}--").as_bytes());

    let ct = format!(
        r#"Multipart/Related; boundary={boundary}; type="application/xop+xml"; start="<SoapEnvelopePart@>"; start-info="application/soap+xml""#
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_str(&ct).unwrap())],
        body,
    )
        .into_response()
}

fn soap_response(status: StatusCode, xml: impl Into<String>) -> axum::response::Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/soap+xml; charset=utf-8"),
        )],
        xml.into(),
    )
        .into_response()
}

fn no_images_available_fault_xml() -> &'static str {
    r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                   xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
         <s:Body>
           <s:Fault>
             <s:Code>
               <s:Value>s:Sender</s:Value>
               <s:Subcode><s:Value>wscn:ClientErrorNoImagesAvailable</s:Value></s:Subcode>
             </s:Code>
             <s:Reason><s:Text xml:lang="en">No images available</s:Text></s:Reason>
           </s:Fault>
         </s:Body>
       </s:Envelope>"#
}

fn test_app_config(ip: &str, port: u16, output_dir: String, profiles: Vec<ScanProfile>) -> AppConfig {
    AppConfig {
        ip: ip.to_string(),
        port,
        output_dir,
        endpoint: "/wsd/scan".to_string(),
        subscription_ttl: 300,
        removal_grace_ms: 100,
        renew_check_interval: 1,
        renew_threshold: 60,
        sane: None,
        wsd: Some(WsdConfig {
            enabled: true,
            timeout: 30,
            converters: HashMap::new(),
        }),
        mfnp: None,
        profiles,
        discovery: DiscoveryConfig::default(),
    }
}

#[tokio::test]
async fn e2e_canon_adf_scan_negotiates_config_and_retrieves_mtom_pages() {
    let out_dir = tempfile::tempdir().unwrap();
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let scan_url = format!("http://{mock_addr}/wsd/scan");
    let mex_url = format!("http://{mock_addr}/wsd/mex");

    let captured_headers = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let captured_create_xml = Arc::new(Mutex::new(None::<String>));
    let captured_notify = Arc::new(Mutex::new(None::<(String, String)>));
    let retrieve_calls = Arc::new(AtomicU32::new(0));
    let cancel_calls = Arc::new(AtomicU32::new(0));
    let unsubscribe_calls = Arc::new(AtomicU32::new(0));

    let page1_bytes = vec![0xFFu8, 0xD8, 0xFF, 0xE0, 0xAA, 0x01, 0xFF, 0xD9];
    let page2_bytes = vec![0xFFu8, 0xD8, 0xFF, 0xE0, 0xBB, 0x02, 0xFF, 0xD9];

    let scan_url_for_mex = scan_url.clone();
    let scan_url_for_scan = scan_url.clone();
    let hdrs_ref = Arc::clone(&captured_headers);
    let create_ref = Arc::clone(&captured_create_xml);
    let notify_ref = Arc::clone(&captured_notify);
    let retrieve_ref = Arc::clone(&retrieve_calls);
    let cancel_ref = Arc::clone(&cancel_calls);
    let unsub_ref = Arc::clone(&unsubscribe_calls);
    let p1 = page1_bytes.clone();
    let p2 = page2_bytes.clone();

    let mock_app = Router::new()
        .route(
            "/wsd/mex",
            post(move |headers: HeaderMap| {
                let ct = headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let accept = headers
                    .get(header::ACCEPT)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                hdrs_ref.lock().unwrap().push((ct, accept));
                let xml = mex_metadata_xml(&scan_url_for_mex);
                async move { soap_response(StatusCode::OK, xml) }
            }),
        )
        .route(
            "/wsd/scan",
            post(move |headers: HeaderMap, body: Bytes| {
                let scan_url = scan_url_for_scan.clone();
                let create_ref = Arc::clone(&create_ref);
                let notify_ref = Arc::clone(&notify_ref);
                let retrieve_ref = Arc::clone(&retrieve_ref);
                let cancel_ref = Arc::clone(&cancel_ref);
                let unsub_ref = Arc::clone(&unsub_ref);
                let p1 = p1.clone();
                let p2 = p2.clone();
                async move {
                    let ct = headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert!(
                        ct.contains("action=\""),
                        "expected SOAP 1.2 action parameter in Content-Type: {ct}"
                    );
                    let req_xml = String::from_utf8(body.to_vec()).unwrap();
                    let doc = roxmltree::Document::parse(&req_xml).unwrap();
                    let action = header_action(&doc).unwrap();

                    match action.as_str() {
                        scan::action::GET_SCANNER_ELEMENTS => soap_response(
                            StatusCode::OK,
                            r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                             xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                 <env:Body>
                                   <wscn:GetScannerElementsResponse>
                                     <wscn:ScannerElements>
                                       <wscn:ElementData Name="wscn:ScannerConfiguration" Valid="true">
                                         <wscn:ScannerConfiguration>
                                           <wscn:DeviceSettings>
                                             <wscn:FormatsSupported><wscn:FormatValue>exif</wscn:FormatValue></wscn:FormatsSupported>
                                             <wscn:CompressionQualityFactorSupported>
                                               <wscn:MinValue>50</wscn:MinValue><wscn:MaxValue>50</wscn:MaxValue>
                                             </wscn:CompressionQualityFactorSupported>
                                             <wscn:ContentTypesSupported>
                                               <wscn:ContentTypeValue>Text</wscn:ContentTypeValue>
                                               <wscn:ContentTypeValue>Photo</wscn:ContentTypeValue>
                                             </wscn:ContentTypesSupported>
                                             <wscn:DocumentSizeAutoDetectSupported>false</wscn:DocumentSizeAutoDetectSupported>
                                           </wscn:DeviceSettings>
                                           <wscn:Platen>
                                             <wscn:PlatenResolutions>
                                               <wscn:Widths><wscn:Width>150</wscn:Width><wscn:Width>300</wscn:Width></wscn:Widths>
                                               <wscn:Heights><wscn:Height>150</wscn:Height><wscn:Height>300</wscn:Height></wscn:Heights>
                                             </wscn:PlatenResolutions>
                                           </wscn:Platen>
                                           <wscn:ADF>
                                             <wscn:ADFFront>
                                               <wscn:ADFResolutions>
                                                 <wscn:Widths><wscn:Width>150</wscn:Width><wscn:Width>300</wscn:Width></wscn:Widths>
                                                 <wscn:Heights><wscn:Height>150</wscn:Height><wscn:Height>300</wscn:Height></wscn:Heights>
                                               </wscn:ADFResolutions>
                                             </wscn:ADFFront>
                                           </wscn:ADF>
                                         </wscn:ScannerConfiguration>
                                       </wscn:ElementData>
                                     </wscn:ScannerElements>
                                   </wscn:GetScannerElementsResponse>
                                 </env:Body>
                               </env:Envelope>"#,
                        ),
                        eventing::ACTION_SUBSCRIBE => {
                            let sub_body = find_child(body_element(&doc).unwrap(), eventing::NS, "Subscribe").unwrap();
                            let notify = find_child(sub_body, eventing::NS, "Delivery")
                                .and_then(|d| find_child(d, eventing::NS, "NotifyTo"))
                                .unwrap();
                            let notify_addr = child_text(notify, wsa::NS, "Address").unwrap();
                            let client_id = find_child(notify, wsa::NS, "ReferenceParameters")
                                .and_then(|rp| child_text(rp, eventing::NS, "Identifier"))
                                .unwrap();
                            *notify_ref.lock().unwrap() = Some((notify_addr, client_id));

                            soap_response(
                                StatusCode::OK,
                                format!(
                                    r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                     xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                                                     xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                                                     xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                         <env:Body>
                                           <wse:SubscribeResponse>
                                             <wse:SubscriptionManager>
                                               <wsa:Address>{scan_url}</wsa:Address>
                                               <wsa:ReferenceParameters>
                                                 <wse:Identifier>urn:uuid:sub-e2e</wse:Identifier>
                                               </wsa:ReferenceParameters>
                                             </wse:SubscriptionManager>
                                             <wse:Expires>PT5M</wse:Expires>
                                             <wscn:DestinationResponses>
                                               <wscn:DestinationResponse>
                                                 <wscn:ClientContext>p1</wscn:ClientContext>
                                                 <wscn:DestinationToken>1:1:p1</wscn:DestinationToken>
                                               </wscn:DestinationResponse>
                                             </wscn:DestinationResponses>
                                           </wse:SubscribeResponse>
                                         </env:Body>
                                       </env:Envelope>"#
                                ),
                            )
                        }
                        scan::action::CREATE_JOB => {
                            *create_ref.lock().unwrap() = Some(req_xml);
                            soap_response(
                                StatusCode::OK,
                                r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                 xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                     <env:Body>
                                       <wscn:CreateScanJobResponse>
                                         <wscn:JobId>701</wscn:JobId>
                                         <wscn:JobToken>tok-701</wscn:JobToken>
                                         <wscn:DocumentFinalParameters>
                                           <wscn:Format>exif</wscn:Format>
                                           <wscn:ImagesToTransfer>0</wscn:ImagesToTransfer>
                                         </wscn:DocumentFinalParameters>
                                       </wscn:CreateScanJobResponse>
                                     </env:Body>
                                   </env:Envelope>"#,
                            )
                        }
                        scan::action::RETRIEVE_IMAGE => {
                            let call = retrieve_ref.fetch_add(1, Ordering::Relaxed) + 1;
                            match call {
                                1 => canon_mtom_image_response("___Canon_Boundary_1___", "page-1@", &p1),
                                2 => canon_mtom_image_response("___Canon_Boundary_2___", "page-2@", &p2),
                                _ => soap_response(StatusCode::BAD_REQUEST, no_images_available_fault_xml()),
                            }
                        }
                        scan::action::CANCEL_JOB => {
                            cancel_ref.fetch_add(1, Ordering::Relaxed);
                            StatusCode::OK.into_response()
                        }
                        eventing::ACTION_UNSUBSCRIBE => {
                            unsub_ref.fetch_add(1, Ordering::Relaxed);
                            StatusCode::OK.into_response()
                        }
                        other => panic!("Unexpected SOAP action: {other}"),
                    }
                }
            }),
        );

    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    // Spin up real callback HTTP server + host managers
    let cb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cb_port = cb_listener.local_addr().unwrap().port();
    let cfg = test_app_config(
        "127.0.0.1",
        cb_port,
        out_dir.path().to_string_lossy().into_owned(),
        vec![ScanProfile {
            id: "p1".to_string(),
            name: "Scan ADF 600".to_string(),
            resolution: 600,
            source: Some("ADF".to_string()),
            mode: None,
            format: None,
            converter: None,
        }],
    );

    let cfg = Arc::new(cfg);
    let cancel = CancellationToken::new();
    let soap = SoapHttpClient::new().unwrap();
    let sane = Arc::new(SaneScanner::new(None));
    let converter = ImageConverterService::from_current_dir();
    let scanner = Arc::new(WsScanner::new(soap, sane, converter, cfg.clone()));

    let repo = Arc::new(DeviceRepository::new());
    let removal_tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(100)));
    let device_manager = Arc::new(DeviceManager::new(
        cfg.clone(),
        Arc::clone(&repo),
        Arc::clone(&removal_tracker),
        scanner.clone(),
    ));
    let (scan_job_manager, scan_job_rx) = ScanJobManager::new(
        cfg.clone(),
        Arc::clone(&repo),
        scanner.clone(),
        cancel.clone(),
    );

    let job_task = tokio::spawn(Arc::clone(&scan_job_manager).run_processor(scan_job_rx));
    let router = build_callback_router(
        &cfg.endpoint,
        scan_job_manager.clone() as Arc<dyn ScanJobStarter>,
        device_manager.clone() as Arc<dyn SubscriptionEndHandler>,
    );
    let http_cancel = cancel.clone();
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(
            cb_listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { http_cancel.cancelled().await })
        .await;
    });

    device_manager
        .add_device(
            "urn:uuid:canon-e2e".to_string(),
            vec![mex_url],
            "ScanDeviceType".to_string(),
            AppSequence {
                instance_id: 1,
                sequence_id: None,
                message_number: 1,
            },
            2,
        )
        .await
        .unwrap();

    // Verify WS-Transfer Get sent Accept + Content-Type with action
    {
        let hdrs = captured_headers.lock().unwrap();
        assert!(hdrs[0].0.contains(transfer::ACTION_GET));
        assert!(hdrs[0].1.contains("application/soap+xml"));
        assert!(hdrs[0].1.contains("multipart/related"));
    }

    // Mock scanner pushes real HTTP ScanAvailableEvent to our callback server
    let (notify_addr, client_sub_id) = captured_notify.lock().unwrap().clone().unwrap();
    let event_xml = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                       xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                       xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                       xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
             <s:Header>
               <wsa:Action>{action}</wsa:Action>
               <wsa:MessageID>urn:uuid:evt-1</wsa:MessageID>
               <wsa:To>{notify_addr}</wsa:To>
               <wse:Identifier>{client_sub_id}</wse:Identifier>
             </s:Header>
             <s:Body>
               <wscn:ScanAvailableEvent>
                 <wscn:ClientContext>p1</wscn:ClientContext>
                 <wscn:ScanIdentifier>ADF-Scan-1</wscn:ScanIdentifier>
               </wscn:ScanAvailableEvent>
             </s:Body>
           </s:Envelope>"#,
        action = scan::callback::SCAN_AVAILABLE,
    );

    let http = reqwest::Client::new();
    let cb_resp = http
        .post(&notify_addr)
        .header(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(event_xml)
        .send()
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::ACCEPTED);
    assert!(cb_resp.bytes().await.unwrap().is_empty());

    // Wait for both pages to be retrieved and saved
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let count = std::fs::read_dir(out_dir.path()).unwrap().count();
        if count == 2 || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut saved: Vec<(String, Vec<u8>)> = std::fs::read_dir(out_dir.path())
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&p).unwrap(),
            )
        })
        .collect();
    saved.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(saved.len(), 2);
    assert!(saved.iter().all(|(name, _)| name.ends_with(".jpg")));
    let payloads: Vec<&[u8]> = saved.iter().map(|(_, b)| b.as_slice()).collect();
    assert!(payloads.contains(&page1_bytes.as_slice()));
    assert!(payloads.contains(&page2_bytes.as_slice()));

    // Verify CreateScanJob negotiated Canon's ScannerConfiguration
    let create_xml = captured_create_xml.lock().unwrap().clone().unwrap();
    let cdoc = roxmltree::Document::parse(&create_xml).unwrap();
    let doc_params = find_child(body_element(&cdoc).unwrap(), scan::NS, "CreateScanJobRequest")
        .and_then(|r| find_child(r, scan::NS, "ScanTicket"))
        .and_then(|t| find_child(t, scan::NS, "DocumentParameters"))
        .unwrap();
    assert_eq!(child_text(doc_params, scan::NS, "Format").as_deref(), Some("exif"));
    assert_eq!(
        child_text(doc_params, scan::NS, "CompressionQualityFactor").as_deref(),
        Some("50")
    );
    assert_eq!(
        child_text(doc_params, scan::NS, "ImagesToTransfer").as_deref(),
        Some("0")
    );
    assert_eq!(
        child_text(doc_params, scan::NS, "InputSource").as_deref(),
        Some("ADF")
    );
    assert!(find_child(doc_params, scan::NS, "InputSize").is_none());
    let res_node = find_child(doc_params, scan::NS, "MediaSides")
        .and_then(|ms| find_child(ms, scan::NS, "MediaFront"))
        .and_then(|mf| find_child(mf, scan::NS, "Resolution"))
        .unwrap();
    assert_eq!(child_text(res_node, scan::NS, "Width").as_deref(), Some("300"));
    assert_eq!(child_text(res_node, scan::NS, "Height").as_deref(), Some("300"));
    assert_eq!(cancel_calls.load(Ordering::Relaxed), 0);

    cancel.cancel();
    let _ = tokio::join!(job_task, http_task);
    device_manager.shutdown(Duration::from_secs(2)).await;
    assert_eq!(unsubscribe_calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn callback_http_server_enforces_soap12_faults_and_handles_subscription_end() {
    let out_dir = tempfile::tempdir().unwrap();
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let scan_url = format!("http://{mock_addr}/wsd/scan");
    let mex_url = format!("http://{mock_addr}/wsd/mex");

    let sub_counter = Arc::new(AtomicU32::new(0));
    let sub_counter_ref = Arc::clone(&sub_counter);
    let scan_url_mex = scan_url.clone();
    let scan_url_sub = scan_url.clone();

    let mock_app = Router::new()
        .route(
            "/wsd/mex",
            post(move || {
                let xml = mex_metadata_xml(&scan_url_mex);
                async move { soap_response(StatusCode::OK, xml) }
            }),
        )
        .route(
            "/wsd/scan",
            post(move |body: Bytes| {
                let sub_counter_ref = Arc::clone(&sub_counter_ref);
                let scan_url = scan_url_sub.clone();
                async move {
                    let req_xml = String::from_utf8(body.to_vec()).unwrap();
                    let doc = roxmltree::Document::parse(&req_xml).unwrap();
                    match header_action(&doc).unwrap().as_str() {
                        scan::action::GET_SCANNER_ELEMENTS => soap_response(
                            StatusCode::BAD_REQUEST,
                            no_images_available_fault_xml(),
                        ),
                        eventing::ACTION_SUBSCRIBE => {
                            let n = sub_counter_ref.fetch_add(1, Ordering::Relaxed) + 1;
                            soap_response(
                                StatusCode::OK,
                                format!(
                                    r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                     xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                                                     xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                                                     xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                         <env:Body>
                                           <wse:SubscribeResponse>
                                             <wse:SubscriptionManager>
                                               <wsa:Address>{scan_url}</wsa:Address>
                                               <wsa:ReferenceParameters>
                                                 <wse:Identifier>urn:uuid:sub-{n}</wse:Identifier>
                                               </wsa:ReferenceParameters>
                                             </wse:SubscriptionManager>
                                             <wse:Expires>PT5M</wse:Expires>
                                             <wscn:DestinationResponses>
                                               <wscn:DestinationResponse>
                                                 <wscn:ClientContext>p1</wscn:ClientContext>
                                                 <wscn:DestinationToken>tok-{n}</wscn:DestinationToken>
                                               </wscn:DestinationResponse>
                                             </wscn:DestinationResponses>
                                           </wse:SubscribeResponse>
                                         </env:Body>
                                       </env:Envelope>"#
                                ),
                            )
                        }
                        _ => StatusCode::OK.into_response(),
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let cb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cb_addr = cb_listener.local_addr().unwrap();
    let cb_url = format!("http://{cb_addr}/wsd/scan");
    let cfg = test_app_config(
        "127.0.0.1",
        cb_addr.port(),
        out_dir.path().to_string_lossy().into_owned(),
        vec![ScanProfile {
            id: "p1".to_string(),
            name: "Scan 300".to_string(),
            resolution: 300,
            source: None,
            mode: None,
            format: None,
            converter: None,
        }],
    );

    let cancel = CancellationToken::new();
    let cfg = Arc::new(cfg);
    let soap = SoapHttpClient::new().unwrap();
    let scanner = Arc::new(WsScanner::new(
        soap,
        Arc::new(SaneScanner::new(None)),
        ImageConverterService::from_current_dir(),
        cfg.clone(),
    ));
    let repo = Arc::new(DeviceRepository::new());
    let removal_tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(100)));
    let device_manager = Arc::new(DeviceManager::new(
        cfg.clone(),
        Arc::clone(&repo),
        Arc::clone(&removal_tracker),
        scanner.clone(),
    ));
    let (scan_job_manager, _rx) = ScanJobManager::new(
        cfg.clone(),
        Arc::clone(&repo),
        scanner.clone(),
        cancel.clone(),
    );

    let router = build_callback_router(
        &cfg.endpoint,
        scan_job_manager.clone() as Arc<dyn ScanJobStarter>,
        device_manager.clone() as Arc<dyn SubscriptionEndHandler>,
    );
    let http_cancel = cancel.clone();
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(
            cb_listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { http_cancel.cancelled().await })
        .await;
    });

    device_manager
        .add_device(
            "urn:uuid:fault-dev".to_string(),
            vec![mex_url],
            "ScanDeviceType".to_string(),
            AppSequence {
                instance_id: 1,
                sequence_id: None,
                message_number: 1,
            },
            1,
        )
        .await
        .unwrap();

    let http = reqwest::Client::new();

    // 1. Unsupported Content-Type -> 415
    let r415 = http
        .post(&cb_url)
        .header(header::CONTENT_TYPE, "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r415.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 2. SOAP 1.1 Envelope -> 500 VersionMismatch
    let r_vm = http
        .post(&cb_url)
        .header(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body/></s:Envelope>"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_vm.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let vm_text = r_vm.text().await.unwrap();
    let vm_doc = roxmltree::Document::parse(&vm_text).unwrap();
    assert_eq!(
        check_fault(&vm_doc).unwrap_err().code.as_deref(),
        Some("s:VersionMismatch")
    );

    // 3. Unknown mustUnderstand header -> 500 MustUnderstand + NotUnderstood
    let r_mu = http
        .post(&cb_url)
        .header(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                           xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                           xmlns:x="http://example.org/x">
                 <s:Header>
                   <x:Unknown s:mustUnderstand="1" />
                   <wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/scan/JobStatusEvent</wsa:Action>
                 </s:Header>
                 <s:Body />
               </s:Envelope>"#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r_mu.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let mu_text = r_mu.text().await.unwrap();
    assert!(mu_text.contains("NotUnderstood"));
    let mu_doc = roxmltree::Document::parse(&mu_text).unwrap();
    assert_eq!(
        check_fault(&mu_doc).unwrap_err().code.as_deref(),
        Some("s:MustUnderstand")
    );

    // 4. Non-anonymous ReplyTo -> 400 InvalidMessageInformationHeader
    let r_rt = http
        .post(&cb_url)
        .header(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                           xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">
                 <s:Header>
                   <wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/scan/JobStatusEvent</wsa:Action>
                   <wsa:ReplyTo><wsa:Address>http://10.0.0.5/reply</wsa:Address></wsa:ReplyTo>
                 </s:Header>
                 <s:Body />
               </s:Envelope>"#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r_rt.status(), StatusCode::BAD_REQUEST);
    let rt_text = r_rt.text().await.unwrap();
    let rt_doc = roxmltree::Document::parse(&rt_text).unwrap();
    assert_eq!(
        check_fault(&rt_doc).unwrap_err().subcode_local(),
        Some("InvalidMessageInformationHeader")
    );

    // 5. SubscriptionEnd (SourceCanceling) -> 202 Accepted + automatic resubscribe to sub-2
    let client_id_1 = repo
        .get_by_id("urn:uuid:fault-dev")
        .unwrap()
        .subscriptions[&SubscriptionEventType::ScanAvailableEvent]
        .client_identifier
        .clone();
    let sub_end_cancel = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                       xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                       xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing">
             <s:Header>
               <wsa:Action>{action}</wsa:Action>
               <wse:Identifier>{client_id_1}</wse:Identifier>
             </s:Header>
             <s:Body>
               <wse:SubscriptionEnd>
                 <wse:Status>{status}</wse:Status>
               </wse:SubscriptionEnd>
             </s:Body>
           </s:Envelope>"#,
        action = eventing::ACTION_SUBSCRIPTION_END,
        status = eventing::STATUS_SOURCE_CANCELING,
    );
    let r_se1 = http
        .post(&cb_url)
        .header(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(sub_end_cancel)
        .send()
        .await
        .unwrap();
    assert_eq!(r_se1.status(), StatusCode::ACCEPTED);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(d) = repo.get_by_id("urn:uuid:fault-dev")
            && d.subscriptions[&SubscriptionEventType::ScanAvailableEvent].identifier
                == "urn:uuid:sub-2"
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for resubscribe");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 6. SubscriptionEnd (SourceShuttingDown) -> 202 Accepted + device removed
    let client_id_2 = repo
        .get_by_id("urn:uuid:fault-dev")
        .unwrap()
        .subscriptions[&SubscriptionEventType::ScanAvailableEvent]
        .client_identifier
        .clone();
    let sub_end_shutdown = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                       xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                       xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing">
             <s:Header>
               <wsa:Action>{action}</wsa:Action>
               <wse:Identifier>{client_id_2}</wse:Identifier>
             </s:Header>
             <s:Body>
               <wse:SubscriptionEnd>
                 <wse:Status>{status}</wse:Status>
               </wse:SubscriptionEnd>
             </s:Body>
           </s:Envelope>"#,
        action = eventing::ACTION_SUBSCRIPTION_END,
        status = eventing::STATUS_SOURCE_SHUTTING_DOWN,
    );
    let r_se2 = http
        .post(&cb_url)
        .header(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(sub_end_shutdown)
        .send()
        .await
        .unwrap();
    assert_eq!(r_se2.status(), StatusCode::ACCEPTED);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while repo.get_by_id("urn:uuid:fault-dev").is_some() {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for device removal");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    cancel.cancel();
    let _ = http_task.await;
}

#[tokio::test]
async fn subscription_renew_http_preserves_epr_recovers_on_unable_to_renew_and_handles_corrupt_address() {
    let out_dir = tempfile::tempdir().unwrap();
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let scan_url = format!("http://{mock_addr}/wsd/scan");
    let sub_mgr_url = format!("http://{mock_addr}/wsd/sub-mgr");
    let mex_url = format!("http://{mock_addr}/wsd/mex");

    let sub_count = Arc::new(AtomicU32::new(0));
    let sub_mgr_renew_xml = Arc::new(Mutex::new(None::<String>));
    let fallback_renew_calls = Arc::new(AtomicU32::new(0));
    let fallback_unsub_calls = Arc::new(AtomicU32::new(0));

    let scan_url_mex = scan_url.clone();
    let sub_mgr_for_scan = sub_mgr_url.clone();
    let sub_count_ref = Arc::clone(&sub_count);
    let sub_mgr_renew_ref = Arc::clone(&sub_mgr_renew_xml);
    let fallback_renew_ref = Arc::clone(&fallback_renew_calls);
    let fallback_unsub_ref = Arc::clone(&fallback_unsub_calls);

    let mock_app = Router::new()
        .route(
            "/wsd/mex",
            post(move || {
                let xml = mex_metadata_xml(&scan_url_mex);
                async move { soap_response(StatusCode::OK, xml) }
            }),
        )
        .route(
            "/wsd/sub-mgr",
            post(move |body: Bytes| {
                let sub_mgr_renew_ref = Arc::clone(&sub_mgr_renew_ref);
                async move {
                    let req_xml = String::from_utf8(body.to_vec()).unwrap();
                    *sub_mgr_renew_ref.lock().unwrap() = Some(req_xml);
                    soap_response(
                        StatusCode::BAD_REQUEST,
                        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                                       xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing">
                             <s:Body>
                               <s:Fault>
                                 <s:Code>
                                   <s:Value>s:Sender</s:Value>
                                   <s:Subcode><s:Value>wse:UnableToRenew</s:Value></s:Subcode>
                                 </s:Code>
                                 <s:Reason><s:Text xml:lang="en">Subscription expired</s:Text></s:Reason>
                               </s:Fault>
                             </s:Body>
                           </s:Envelope>"#,
                    )
                }
            }),
        )
        .route(
            "/wsd/scan",
            post(move |body: Bytes| {
                let sub_count_ref = Arc::clone(&sub_count_ref);
                let sub_mgr_url = sub_mgr_for_scan.clone();
                let fallback_renew_ref = Arc::clone(&fallback_renew_ref);
                let fallback_unsub_ref = Arc::clone(&fallback_unsub_ref);
                async move {
                    let req_xml = String::from_utf8(body.to_vec()).unwrap();
                    let doc = roxmltree::Document::parse(&req_xml).unwrap();
                    match header_action(&doc).unwrap().as_str() {
                        scan::action::GET_SCANNER_ELEMENTS => {
                            soap_response(StatusCode::BAD_REQUEST, no_images_available_fault_xml())
                        }
                        eventing::ACTION_SUBSCRIBE => {
                            let n = sub_count_ref.fetch_add(1, Ordering::Relaxed) + 1;
                            if n == 1 {
                                soap_response(
                                    StatusCode::OK,
                                    format!(
                                        r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                         xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                                                         xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                                                         xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                                                         xmlns:ext="http://example.org/ext">
                                             <env:Body>
                                               <wse:SubscribeResponse>
                                                 <wse:SubscriptionManager>
                                                   <wsa:Address>{sub_mgr_url}</wsa:Address>
                                                   <wsa:ReferenceProperties>
                                                     <ext:Token>prop-xyz</ext:Token>
                                                   </wsa:ReferenceProperties>
                                                   <wsa:ReferenceParameters>
                                                     <wse:Identifier>urn:uuid:sub-r1</wse:Identifier>
                                                   </wsa:ReferenceParameters>
                                                 </wse:SubscriptionManager>
                                                 <wse:Expires>PT2S</wse:Expires>
                                                 <wscn:DestinationResponses>
                                                   <wscn:DestinationResponse>
                                                     <wscn:ClientContext>p1</wscn:ClientContext>
                                                     <wscn:DestinationToken>tok-r1</wscn:DestinationToken>
                                                   </wscn:DestinationResponse>
                                                 </wscn:DestinationResponses>
                                               </wse:SubscribeResponse>
                                             </env:Body>
                                           </env:Envelope>"#
                                    ),
                                )
                            } else {
                                // Reproduce Canon MF220 firmware bug: corrupt non-URL Address "p6"
                                soap_response(
                                    StatusCode::OK,
                                    r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                     xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                                                     xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                                                     xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                         <env:Body>
                                           <wse:SubscribeResponse>
                                             <wse:SubscriptionManager>
                                               <wsa:Address>p6</wsa:Address>
                                               <wsa:ReferenceParameters>
                                                 <wse:Identifier>urn:uuid:sub-r2</wse:Identifier>
                                               </wsa:ReferenceParameters>
                                             </wse:SubscriptionManager>
                                             <wse:Expires>PT2S</wse:Expires>
                                             <wscn:DestinationResponses>
                                               <wscn:DestinationResponse>
                                                 <wscn:ClientContext>p1</wscn:ClientContext>
                                                 <wscn:DestinationToken>tok-r2</wscn:DestinationToken>
                                               </wscn:DestinationResponse>
                                             </wscn:DestinationResponses>
                                           </wse:SubscribeResponse>
                                         </env:Body>
                                       </env:Envelope>"#,
                                )
                            }
                        }
                        eventing::ACTION_RENEW => {
                            fallback_renew_ref.fetch_add(1, Ordering::Relaxed);
                            soap_response(
                                StatusCode::OK,
                                r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                 xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing">
                                     <env:Body>
                                       <wse:RenewResponse><wse:Expires>PT1H</wse:Expires></wse:RenewResponse>
                                     </env:Body>
                                   </env:Envelope>"#,
                            )
                        }
                        eventing::ACTION_UNSUBSCRIBE => {
                            fallback_unsub_ref.fetch_add(1, Ordering::Relaxed);
                            StatusCode::OK.into_response()
                        }
                        other => panic!("Unexpected SOAP action: {other}"),
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let cfg = test_app_config(
        "127.0.0.1",
        5000,
        out_dir.path().to_string_lossy().into_owned(),
        vec![ScanProfile {
            id: "p1".to_string(),
            name: "Scan 300".to_string(),
            resolution: 300,
            source: None,
            mode: None,
            format: None,
            converter: None,
        }],
    );

    let cfg = Arc::new(cfg);
    let soap = SoapHttpClient::new().unwrap();
    let scanner = Arc::new(WsScanner::new(
        soap,
        Arc::new(SaneScanner::new(None)),
        ImageConverterService::from_current_dir(),
        cfg.clone(),
    ));
    let repo = Arc::new(DeviceRepository::new());
    let tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(100)));
    let device_manager = Arc::new(DeviceManager::new(
        cfg.clone(),
        Arc::clone(&repo),
        Arc::clone(&tracker),
        scanner.clone(),
    ));
    let renew_service = Arc::new(SubscriptionRenewService::new(
        cfg,
        Arc::clone(&repo),
        scanner.clone(),
    ));

    device_manager
        .add_device(
            "urn:uuid:renew-dev".to_string(),
            vec![mex_url],
            "ScanDeviceType".to_string(),
            AppSequence {
                instance_id: 1,
                sequence_id: None,
                message_number: 1,
            },
            1,
        )
        .await
        .unwrap();

    let cancel = CancellationToken::new();

    // Pass 1: Renew at /wsd/sub-mgr gets UnableToRenew -> immediate re-Subscribe (sub-r2 with corrupt Address "p6")
    renew_service.check_and_renew_once(&cancel).await;

    let renew_xml = sub_mgr_renew_xml.lock().unwrap().clone().unwrap();
    let rdoc = roxmltree::Document::parse(&renew_xml).unwrap();
    let rheader = header_element(&rdoc).unwrap();
    let token_el = find_child(rheader, "http://example.org/ext", "Token").unwrap();
    assert_eq!(token_el.text(), Some("prop-xyz"));
    assert!(token_el.attribute((soap::NS, "mustUnderstand")).is_none());
    let id_el = find_child(rheader, eventing::NS, "Identifier").unwrap();
    assert_eq!(id_el.text(), Some("urn:uuid:sub-r1"));
    assert!(id_el.attribute((soap::NS, "mustUnderstand")).is_none());

    let dev = repo.get_by_id("urn:uuid:renew-dev").unwrap();
    let sub2 = &dev.subscriptions[&SubscriptionEventType::ScanAvailableEvent];
    assert_eq!(sub2.identifier, "urn:uuid:sub-r2");
    assert_eq!(sub2.manager_address, scan_url);

    // Pass 2: Renew of sub-r2 succeeds on fallback scan_service_address
    renew_service.check_and_renew_once(&cancel).await;
    assert_eq!(fallback_renew_calls.load(Ordering::Relaxed), 1);

    device_manager.shutdown(Duration::from_secs(2)).await;
    assert_eq!(fallback_unsub_calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn multi_xaddr_fallback_png_format_negotiation_and_get_elements_fault_tolerance() {
    let out_dir = tempfile::tempdir().unwrap();
    // Allocate and immediately drop a TCP listener to obtain a guaranteed closed loopback port
    let dead_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp.local_addr().unwrap().port()
    };
    let dead_mex_url = format!("http://127.0.0.1:{dead_port}/wsd/mex");

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let scan_url = format!("http://{mock_addr}/wsd/scan");
    let mex_url = format!("http://{mock_addr}/wsd/mex");

    // PNG signature + IEND chunk (real PNGs end with IEND CRC, not raw LF)
    let png_bytes = vec![
        0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x00, b'I', b'E',
        b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ];
    let captured_doc_name = Arc::new(Mutex::new(None::<String>));
    let fail_elements = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let scan_url_mex = scan_url.clone();
    let scan_url_scan = scan_url.clone();
    let doc_name_ref = Arc::clone(&captured_doc_name);
    let fail_elements_ref = Arc::clone(&fail_elements);
    let png_for_route = png_bytes.clone();

    let mock_app = Router::new()
        .route(
            "/wsd/mex",
            post(move || {
                let xml = mex_metadata_xml(&scan_url_mex);
                async move { soap_response(StatusCode::OK, xml) }
            }),
        )
        .route(
            "/wsd/scan",
            post(move |body: Bytes| {
                let scan_url = scan_url_scan.clone();
                let doc_name_ref = Arc::clone(&doc_name_ref);
                let fail_elements_ref = Arc::clone(&fail_elements_ref);
                let png = png_for_route.clone();
                async move {
                    let req_xml = String::from_utf8(body.to_vec()).unwrap();
                    let doc = roxmltree::Document::parse(&req_xml).unwrap();
                    match header_action(&doc).unwrap().as_str() {
                        scan::action::GET_SCANNER_ELEMENTS => {
                            if fail_elements_ref.load(Ordering::Relaxed) {
                                return soap_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    no_images_available_fault_xml(),
                                );
                            }
                            soap_response(
                                StatusCode::OK,
                                r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                 xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                     <env:Body>
                                       <wscn:GetScannerElementsResponse>
                                         <wscn:ScannerElements>
                                           <wscn:ElementData Name="wscn:ScannerConfiguration" Valid="true">
                                             <wscn:ScannerConfiguration>
                                               <wscn:DeviceSettings>
                                                 <wscn:FormatsSupported><wscn:FormatValue>png</wscn:FormatValue></wscn:FormatsSupported>
                                               </wscn:DeviceSettings>
                                             </wscn:ScannerConfiguration>
                                           </wscn:ElementData>
                                         </wscn:ScannerElements>
                                       </wscn:GetScannerElementsResponse>
                                     </env:Body>
                                   </env:Envelope>"#,
                            )
                        }
                        eventing::ACTION_SUBSCRIBE => soap_response(
                            StatusCode::OK,
                            format!(
                                r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                                                 xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                                                 xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                     <env:Body>
                                       <wse:SubscribeResponse>
                                         <wse:SubscriptionManager>
                                           <wsa:Address>{scan_url}</wsa:Address>
                                           <wsa:ReferenceParameters>
                                             <wse:Identifier>urn:uuid:sub-png</wse:Identifier>
                                           </wsa:ReferenceParameters>
                                         </wse:SubscriptionManager>
                                         <wse:Expires>PT5M</wse:Expires>
                                         <wscn:DestinationResponses>
                                           <wscn:DestinationResponse>
                                             <wscn:ClientContext>p1</wscn:ClientContext>
                                             <wscn:DestinationToken>tok-png</wscn:DestinationToken>
                                           </wscn:DestinationResponse>
                                         </wscn:DestinationResponses>
                                       </wse:SubscribeResponse>
                                     </env:Body>
                                   </env:Envelope>"#
                            ),
                        ),
                        scan::action::CREATE_JOB => {
                            let fmt = find_child(body_element(&doc).unwrap(), scan::NS, "CreateScanJobRequest")
                                .and_then(|r| find_child(r, scan::NS, "ScanTicket"))
                                .and_then(|t| find_child(t, scan::NS, "DocumentParameters"))
                                .and_then(|p| child_text(p, scan::NS, "Format"));
                            assert_eq!(fmt.as_deref(), Some("png"));
                            soap_response(
                                StatusCode::OK,
                                r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                 xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                     <env:Body>
                                       <wscn:CreateScanJobResponse>
                                         <wscn:JobId>55</wscn:JobId>
                                         <wscn:JobToken>tok-55</wscn:JobToken>
                                         <wscn:DocumentFinalParameters>
                                           <wscn:Format>png</wscn:Format>
                                           <wscn:ImagesToTransfer>1</wscn:ImagesToTransfer>
                                         </wscn:DocumentFinalParameters>
                                       </wscn:CreateScanJobResponse>
                                     </env:Body>
                                   </env:Envelope>"#,
                            )
                        }
                        scan::action::RETRIEVE_IMAGE => {
                            let name = find_child(body_element(&doc).unwrap(), scan::NS, "RetrieveImageRequest")
                                .and_then(|r| find_child(r, scan::NS, "DocumentDescription"))
                                .and_then(|d| child_text(d, scan::NS, "DocumentName"));
                            *doc_name_ref.lock().unwrap() = name;
                            canon_mtom_image_response("png-boundary", "img-png@", &png)
                        }
                        _ => StatusCode::OK.into_response(),
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let cfg = test_app_config(
        "127.0.0.1",
        5000,
        out_dir.path().to_string_lossy().into_owned(),
        vec![ScanProfile {
            id: "p1".to_string(),
            name: "Scan 300".to_string(),
            resolution: 300,
            source: None,
            mode: None,
            format: None,
            converter: None,
        }],
    );

    let cancel = CancellationToken::new();
    let cfg = Arc::new(cfg);
    let soap = SoapHttpClient::new().unwrap();
    let scanner = Arc::new(WsScanner::new(
        soap,
        Arc::new(SaneScanner::new(None)),
        ImageConverterService::from_current_dir(),
        cfg.clone(),
    ));
    let repo = Arc::new(DeviceRepository::new());
    let tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(100)));
    let device_manager = Arc::new(DeviceManager::new(
        cfg.clone(),
        Arc::clone(&repo),
        Arc::clone(&tracker),
        scanner.clone(),
    ));
    let (scan_job_manager, scan_job_rx) = ScanJobManager::new(
        cfg,
        Arc::clone(&repo),
        scanner.clone(),
        cancel.clone(),
    );
    let job_task = tokio::spawn(Arc::clone(&scan_job_manager).run_processor(scan_job_rx));

    // Part A: Dead primary XAddr falls back to working secondary XAddr and negotiates PNG
    device_manager
        .add_device(
            "urn:uuid:png-dev".to_string(),
            vec![dead_mex_url, mex_url.clone()],
            "ScanDeviceType".to_string(),
            AppSequence {
                instance_id: 1,
                sequence_id: None,
                message_number: 1,
            },
            1,
        )
        .await
        .unwrap();

    let dev = repo.get_by_id("urn:uuid:png-dev").unwrap();
    assert_eq!(dev.mex_address, mex_url);
    assert_eq!(dev.scan_tickets["p1"].format, "png");

    let client_sub_id = dev.subscriptions[&SubscriptionEventType::ScanAvailableEvent]
        .client_identifier
        .clone();
    scan_job_manager.start_new_job(
        None,
        Some(client_sub_id),
        "p1".to_string(),
        "scan-png-1".to_string(),
        None,
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if std::fs::read_dir(out_dir.path()).unwrap().count() == 1
            || tokio::time::Instant::now() >= deadline
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let entries: Vec<_> = std::fs::read_dir(out_dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].extension().and_then(|e| e.to_str()), Some("png"));
    assert_eq!(std::fs::read(&entries[0]).unwrap(), png_bytes);
    assert_eq!(
        captured_doc_name.lock().unwrap().as_deref(),
        Some("Scan-55-1.png")
    );

    // Part B: Fault on GetScannerElements is non-fatal and falls back to default "jfif"
    fail_elements.store(true, Ordering::Relaxed);
    device_manager
        .add_device(
            "urn:uuid:fallback-dev".to_string(),
            vec![mex_url],
            "ScanDeviceType".to_string(),
            AppSequence {
                instance_id: 1,
                sequence_id: None,
                message_number: 1,
            },
            1,
        )
        .await
        .unwrap();
    assert_eq!(
        repo.get_by_id("urn:uuid:fallback-dev").unwrap().scan_tickets["p1"].format,
        "jfif"
    );

    cancel.cancel();
    let _ = job_task.await;
}

#[tokio::test]
async fn background_converter_pipelines_pages_and_drains_on_graceful_shutdown() {
    let out_dir = tempfile::tempdir().unwrap();
    let script_dir = tempfile::tempdir().unwrap();
    let marker_file = script_dir.path().join("first_convert_done");
    let script_path = script_dir.path().join("slow_convert.sh");
    let script_body = format!(
        "#!/bin/sh\nset -e\nsleep 0.25\ncp \"$1\" \"$2\"\ntouch {:?}\n",
        marker_file.to_string_lossy()
    );
    std::fs::write(&script_path, script_body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms).unwrap();
    }

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let scan_url = format!("http://{mock_addr}/wsd/scan");
    let mex_url = format!("http://{mock_addr}/wsd/mex");

    let retrieve_calls = Arc::new(AtomicU32::new(0));
    let page2_arrived_before_convert = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let all_retrieved = Arc::new(tokio::sync::Notify::new());

    let scan_url_mex = scan_url.clone();
    let scan_url_scan = scan_url.clone();
    let retrieve_ref = Arc::clone(&retrieve_calls);
    let marker_ref = marker_file.clone();
    let flag_ref = Arc::clone(&page2_arrived_before_convert);
    let notify_done = Arc::clone(&all_retrieved);

    let mock_app = Router::new()
        .route(
            "/wsd/mex",
            post(move || {
                let xml = mex_metadata_xml(&scan_url_mex);
                async move { soap_response(StatusCode::OK, xml) }
            }),
        )
        .route(
            "/wsd/scan",
            post(move |body: Bytes| {
                let scan_url = scan_url_scan.clone();
                let retrieve_ref = Arc::clone(&retrieve_ref);
                let marker_ref = marker_ref.clone();
                let flag_ref = Arc::clone(&flag_ref);
                let notify_done = Arc::clone(&notify_done);
                async move {
                    let req_xml = String::from_utf8(body.to_vec()).unwrap();
                    let doc = roxmltree::Document::parse(&req_xml).unwrap();
                    match header_action(&doc).unwrap().as_str() {
                        scan::action::GET_SCANNER_ELEMENTS => {
                            soap_response(StatusCode::BAD_REQUEST, no_images_available_fault_xml())
                        }
                        eventing::ACTION_SUBSCRIBE => soap_response(
                            StatusCode::OK,
                            format!(
                                r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                                                 xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                                                 xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                     <env:Body>
                                       <wse:SubscribeResponse>
                                         <wse:SubscriptionManager>
                                           <wsa:Address>{scan_url}</wsa:Address>
                                           <wsa:ReferenceParameters>
                                             <wse:Identifier>urn:uuid:sub-pipe</wse:Identifier>
                                           </wsa:ReferenceParameters>
                                         </wse:SubscriptionManager>
                                         <wse:Expires>PT5M</wse:Expires>
                                         <wscn:DestinationResponses>
                                           <wscn:DestinationResponse>
                                             <wscn:ClientContext>p1</wscn:ClientContext>
                                             <wscn:DestinationToken>tok-pipe</wscn:DestinationToken>
                                           </wscn:DestinationResponse>
                                         </wscn:DestinationResponses>
                                       </wse:SubscribeResponse>
                                     </env:Body>
                                   </env:Envelope>"#
                            ),
                        ),
                        scan::action::CREATE_JOB => soap_response(
                            StatusCode::OK,
                            r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                             xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                 <env:Body>
                                   <wscn:CreateScanJobResponse>
                                     <wscn:JobId>88</wscn:JobId>
                                     <wscn:JobToken>tok-88</wscn:JobToken>
                                     <wscn:DocumentFinalParameters>
                                       <wscn:ImagesToTransfer>0</wscn:ImagesToTransfer>
                                     </wscn:DocumentFinalParameters>
                                   </wscn:CreateScanJobResponse>
                                 </env:Body>
                               </env:Envelope>"#,
                        ),
                        scan::action::RETRIEVE_IMAGE => {
                            let call = retrieve_ref.fetch_add(1, Ordering::Relaxed) + 1;
                            match call {
                                1 => canon_mtom_image_response("pipe-b1", "p1@", &[0xFF, 0xD8, 0x01, 0xFF, 0xD9]),
                                2 => {
                                    if !marker_ref.exists() {
                                        flag_ref.store(true, Ordering::Relaxed);
                                    }
                                    canon_mtom_image_response("pipe-b2", "p2@", &[0xFF, 0xD8, 0x02, 0xFF, 0xD9])
                                }
                                _ => {
                                    notify_done.notify_one();
                                    soap_response(StatusCode::BAD_REQUEST, no_images_available_fault_xml())
                                }
                            }
                        }
                        _ => StatusCode::OK.into_response(),
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let mut converters = HashMap::new();
    converters.insert(
        "slow".to_string(),
        ConverterConfig {
            command: Some("sh".to_string()),
            args: vec![
                script_path.to_string_lossy().into_owned(),
                "{InputPath}".to_string(),
                "{OutputPath}".to_string(),
            ],
            ext: Some("webp".to_string()),
        },
    );
    let mut cfg = test_app_config(
        "127.0.0.1",
        5000,
        out_dir.path().to_string_lossy().into_owned(),
        vec![ScanProfile {
            id: "p1".to_string(),
            name: "Slow ADF".to_string(),
            resolution: 300,
            source: Some("ADF".to_string()),
            mode: None,
            format: None,
            converter: Some("slow".to_string()),
        }],
    );
    cfg.wsd = Some(WsdConfig {
        enabled: true,
        timeout: 30,
        converters,
    });

    let cancel = CancellationToken::new();
    let cfg = Arc::new(cfg);
    let soap = SoapHttpClient::new().unwrap();
    let scanner = Arc::new(WsScanner::new(
        soap,
        Arc::new(SaneScanner::new(None)),
        ImageConverterService::from_current_dir(),
        cfg.clone(),
    ));
    let repo = Arc::new(DeviceRepository::new());
    let tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(100)));
    let device_manager = Arc::new(DeviceManager::new(
        cfg.clone(),
        Arc::clone(&repo),
        Arc::clone(&tracker),
        scanner.clone(),
    ));
    let (scan_job_manager, scan_job_rx) = ScanJobManager::new(
        cfg,
        Arc::clone(&repo),
        scanner.clone(),
        cancel.clone(),
    );
    let job_task = tokio::spawn(Arc::clone(&scan_job_manager).run_processor(scan_job_rx));

    device_manager
        .add_device(
            "urn:uuid:pipe-dev".to_string(),
            vec![mex_url],
            "ScanDeviceType".to_string(),
            AppSequence {
                instance_id: 1,
                sequence_id: None,
                message_number: 1,
            },
            1,
        )
        .await
        .unwrap();

    let client_sub_id = repo
        .get_by_id("urn:uuid:pipe-dev")
        .unwrap()
        .subscriptions[&SubscriptionEventType::ScanAvailableEvent]
        .client_identifier
        .clone();
    let started_at = Instant::now();
    scan_job_manager.start_new_job(
        None,
        Some(client_sub_id),
        "p1".to_string(),
        "scan-pipe".to_string(),
        Some("ADF".to_string()),
    );

    tokio::time::timeout(Duration::from_secs(3), all_retrieved.notified())
        .await
        .expect("timed out waiting for scanner retrieval");
    assert!(
        page2_arrived_before_convert.load(Ordering::Relaxed),
        "RetrieveImage #2 must not block waiting for page #1 conversion"
    );

    // Cancel right after retrieval finishes: graceful shutdown must still finish both conversions
    cancel.cancel();
    job_task.await.unwrap();
    assert!(started_at.elapsed() >= Duration::from_millis(400));

    let files: Vec<_> = std::fs::read_dir(out_dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files.len(), 2);
    assert!(files.iter().all(|p| p.extension().and_then(|e| e.to_str()) == Some("webp")));
}

#[tokio::test]
async fn ipv6_loopback_end_to_end_callback_and_repository_matching() {
    let Ok(mock_listener) = TcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).await else {
        // Environment without IPv6 loopback support
        return;
    };
    let Ok(cb_listener) = TcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).await else {
        return;
    };

    let out_dir = tempfile::tempdir().unwrap();
    let mock_port = mock_listener.local_addr().unwrap().port();
    let cb_port = cb_listener.local_addr().unwrap().port();
    let scan_url = format!("http://[::1]:{mock_port}/wsd/scan");
    let mex_url = format!("http://[::1]:{mock_port}/wsd/mex");

    let captured_notify_to = Arc::new(Mutex::new(None::<String>));
    let scan_url_mex = scan_url.clone();
    let scan_url_scan = scan_url.clone();
    let notify_ref = Arc::clone(&captured_notify_to);

    let mock_app = Router::new()
        .route(
            "/wsd/mex",
            post(move || {
                let xml = mex_metadata_xml(&scan_url_mex);
                async move { soap_response(StatusCode::OK, xml) }
            }),
        )
        .route(
            "/wsd/scan",
            post(move |body: Bytes| {
                let scan_url = scan_url_scan.clone();
                let notify_ref = Arc::clone(&notify_ref);
                async move {
                    let req_xml = String::from_utf8(body.to_vec()).unwrap();
                    let doc = roxmltree::Document::parse(&req_xml).unwrap();
                    match header_action(&doc).unwrap().as_str() {
                        scan::action::GET_SCANNER_ELEMENTS => {
                            soap_response(StatusCode::BAD_REQUEST, no_images_available_fault_xml())
                        }
                        eventing::ACTION_SUBSCRIBE => {
                            let notify_addr = find_child(body_element(&doc).unwrap(), eventing::NS, "Subscribe")
                                .and_then(|s| find_child(s, eventing::NS, "Delivery"))
                                .and_then(|d| find_child(d, eventing::NS, "NotifyTo"))
                                .and_then(|n| child_text(n, wsa::NS, "Address"))
                                .unwrap();
                            *notify_ref.lock().unwrap() = Some(notify_addr);
                            soap_response(
                                StatusCode::OK,
                                format!(
                                    r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                                     xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                                                     xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                                                     xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                         <env:Body>
                                           <wse:SubscribeResponse>
                                             <wse:SubscriptionManager>
                                               <wsa:Address>{scan_url}</wsa:Address>
                                               <wsa:ReferenceParameters>
                                                 <wse:Identifier>urn:uuid:sub-v6</wse:Identifier>
                                               </wsa:ReferenceParameters>
                                             </wse:SubscriptionManager>
                                             <wse:Expires>PT5M</wse:Expires>
                                             <wscn:DestinationResponses>
                                               <wscn:DestinationResponse>
                                                 <wscn:ClientContext>p1</wscn:ClientContext>
                                                 <wscn:DestinationToken>tok-v6</wscn:DestinationToken>
                                               </wscn:DestinationResponse>
                                             </wscn:DestinationResponses>
                                           </wse:SubscribeResponse>
                                         </env:Body>
                                       </env:Envelope>"#
                                ),
                            )
                        }
                        scan::action::CREATE_JOB => soap_response(
                            StatusCode::OK,
                            r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                                             xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                                 <env:Body>
                                   <wscn:CreateScanJobResponse>
                                     <wscn:JobId>99</wscn:JobId>
                                     <wscn:JobToken>tok-99</wscn:JobToken>
                                     <wscn:DocumentFinalParameters>
                                       <wscn:ImagesToTransfer>1</wscn:ImagesToTransfer>
                                     </wscn:DocumentFinalParameters>
                                   </wscn:CreateScanJobResponse>
                                 </env:Body>
                               </env:Envelope>"#,
                        ),
                        scan::action::RETRIEVE_IMAGE => {
                            canon_mtom_image_response("v6-boundary", "img-v6@", &[0xFF, 0xD8, 0xFF, 0xD9])
                        }
                        _ => StatusCode::OK.into_response(),
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let mut cfg = test_app_config(
        "::1",
        cb_port,
        out_dir.path().to_string_lossy().into_owned(),
        vec![ScanProfile {
            id: "p1".to_string(),
            name: "Scan IPv6".to_string(),
            resolution: 300,
            source: None,
            mode: None,
            format: None,
            converter: None,
        }],
    );
    cfg.discovery.ipv6 = true;

    let cancel = CancellationToken::new();
    let cfg = Arc::new(cfg);
    let soap = SoapHttpClient::new().unwrap();
    let scanner = Arc::new(WsScanner::new(
        soap,
        Arc::new(SaneScanner::new(None)),
        ImageConverterService::from_current_dir(),
        cfg.clone(),
    ));
    let repo = Arc::new(DeviceRepository::new());
    let tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(100)));
    let device_manager = Arc::new(DeviceManager::new(
        cfg.clone(),
        Arc::clone(&repo),
        Arc::clone(&tracker),
        scanner.clone(),
    ));
    let (scan_job_manager, scan_job_rx) = ScanJobManager::new(
        cfg.clone(),
        Arc::clone(&repo),
        scanner.clone(),
        cancel.clone(),
    );
    let job_task = tokio::spawn(Arc::clone(&scan_job_manager).run_processor(scan_job_rx));

    let router = build_callback_router(
        &cfg.endpoint,
        scan_job_manager.clone() as Arc<dyn ScanJobStarter>,
        device_manager.clone() as Arc<dyn SubscriptionEndHandler>,
    );
    let http_cancel = cancel.clone();
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(
            cb_listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { http_cancel.cancelled().await })
        .await;
    });

    device_manager
        .add_device(
            "urn:uuid:v6-dev".to_string(),
            vec![mex_url],
            "ScanDeviceType".to_string(),
            AppSequence {
                instance_id: 1,
                sequence_id: None,
                message_number: 1,
            },
            1,
        )
        .await
        .unwrap();

    let expected_cb = format!("http://[::1]:{cb_port}/wsd/scan");
    assert_eq!(
        captured_notify_to.lock().unwrap().as_deref(),
        Some(expected_cb.as_str())
    );
    assert!(repo.get_by_host_address("::1").is_some());

    // Push ScanAvailableEvent over IPv6 WITHOUT wse:Identifier to exercise IPv6 peer-IP lookup
    let event_xml = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                       xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                       xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
             <s:Header>
               <wsa:Action>{action}</wsa:Action>
               <wsa:To>{expected_cb}</wsa:To>
             </s:Header>
             <s:Body>
               <wscn:ScanAvailableEvent>
                 <wscn:ClientContext>p1</wscn:ClientContext>
                 <wscn:ScanIdentifier>v6-scan-1</wscn:ScanIdentifier>
               </wscn:ScanAvailableEvent>
             </s:Body>
           </s:Envelope>"#,
        action = scan::callback::SCAN_AVAILABLE,
    );
    let resp = reqwest::Client::new()
        .post(&expected_cb)
        .header(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(event_xml)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if std::fs::read_dir(out_dir.path()).unwrap().count() == 1
            || tokio::time::Instant::now() >= deadline
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(std::fs::read_dir(out_dir.path()).unwrap().count(), 1);

    cancel.cancel();
    let _ = tokio::join!(job_task, http_task);
}

#[tokio::test]
async fn e2e_canon_mfnp_register_poll_button_ack_scan_and_unregister() {
    let out_dir = tempfile::tempdir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();

    // Fake `scanimage` script that records its invocation and writes valid JPEG bytes
    let calls_log = bin_dir.path().join("sane-calls.log");
    let fake_scanimage = bin_dir.path().join("fake-scanimage.sh");
    let script = format!(
        "#!/bin/sh\necho \"$*\" >> {:?}\nout=\"\"\nfor arg in \"$@\"; do\n  if [ \"$prev\" = \"--output-file\" ]; then out=\"$arg\"; fi\n  prev=\"$arg\"\ndone\nif [ -n \"$out\" ]; then\n  printf '\\377\\330\\377\\331' > \"$out\"\nelse\n  printf '\\377\\330\\377\\331' > page-0001\n  printf '\\377\\330\\377\\331' > page-0002\n  exit 7\nfi\n",
        calls_log.to_string_lossy()
    );
    std::fs::write(&fake_scanimage, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&fake_scanimage).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_scanimage, perms).unwrap();
    }

    // Mock Canon MF220 UDP server on loopback
    let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_udp.local_addr().unwrap().port();

    let registered_names = Arc::new(Mutex::new(Vec::<String>::new()));
    let ack_count = Arc::new(AtomicU32::new(0));
    let unregister_cookies = Arc::new(Mutex::new(Vec::<u32>::new()));

    let reg_names_srv = Arc::clone(&registered_names);
    let ack_cnt_srv = Arc::clone(&ack_count);
    let unreg_srv = Arc::clone(&unregister_cookies);

    let mock_cancel = CancellationToken::new();
    let mock_cancel_srv = mock_cancel.clone();
    let mock_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let mut poll_idx: u32 = 0;
        let cookie: u32 = 0x0000_fa42;
        loop {
            let (n, peer) = tokio::select! {
                _ = mock_cancel_srv.cancelled() => break,
                res = mock_udp.recv_from(&mut buf) => match res {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            if n < 16 || &buf[0..4] != b"MFNP" {
                continue;
            }
            let cmd = buf[5];
            let seq = u32::from_be_bytes(buf[6..10].try_into().unwrap());
            match cmd {
                MFNP_CMD_DISCOVER => {
                    let mut resp = encode_header(MFNP_TYPE_RESP, MFNP_CMD_DISCOVER, seq, 0, 16).to_vec();
                    resp.extend_from_slice(&[
                        0x00, 0x01, 0x08, 0x00, 0x06, 0x04,
                        0x74, 0xc6, 0x3b, 0x8e, 0x2f, 0xfc,
                        127, 0, 0, 1,
                    ]);
                    let _ = mock_udp.send_to(&resp, peer).await;
                }
                MFNP_CMD_BUTTON if n >= 96 => {
                    let subcmd = u16::from_be_bytes(buf[16..18].try_into().unwrap());
                    let req_cookie = u32::from_be_bytes(buf[20..24].try_into().unwrap());
                    let host_end = buf[24..88].iter().position(|&b| b == 0).unwrap_or(64);
                    let host = String::from_utf8_lossy(&buf[24..24 + host_end]).to_string();

                    match subcmd {
                        MFNP_SUBCMD_UNREGISTER => {
                            if req_cookie != 0 {
                                unreg_srv.lock().unwrap().push(req_cookie);
                            }
                            let mut resp = encode_header(MFNP_TYPE_RESP, MFNP_CMD_BUTTON, seq, 0, 16).to_vec();
                            resp.extend_from_slice(&MFNP_STATUS_OK.to_be_bytes());
                            resp.extend_from_slice(&req_cookie.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            let _ = mock_udp.send_to(&resp, peer).await;
                        }
                        MFNP_SUBCMD_REGISTER => {
                            reg_names_srv.lock().unwrap().push(host);
                            let mut resp = encode_header(MFNP_TYPE_RESP, MFNP_CMD_BUTTON, seq, 0, 16).to_vec();
                            resp.extend_from_slice(&MFNP_STATUS_OK.to_be_bytes());
                            resp.extend_from_slice(&cookie.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            let _ = mock_udp.send_to(&resp, peer).await;
                        }
                        MFNP_SUBCMD_POLL => {
                            poll_idx += 1;
                            // Poll 1: idle; Poll 2: B&W button (0x02); Poll 3: busy; Poll 4: ADF Custom 2 (0x04); rest: idle
                            let (status, event_type, btn) = match poll_idx {
                                2 => (MFNP_STATUS_BUTTON, MFNP_EVENT_TYPE_SCAN, 2u8),
                                3 => (MFNP_STATUS_BUSY, 0, 0),
                                4 => (MFNP_STATUS_BUTTON, MFNP_EVENT_TYPE_SCAN, 4u8),
                                _ => (MFNP_STATUS_OK, 0, 0),
                            };
                            let mut resp = encode_header(MFNP_TYPE_RESP, MFNP_CMD_BUTTON, seq, 0, 21).to_vec();
                            resp.extend_from_slice(&status.to_be_bytes());
                            resp.extend_from_slice(&cookie.to_be_bytes());
                            resp.extend_from_slice(&5u32.to_be_bytes());
                            resp.extend_from_slice(&event_type.to_be_bytes());
                            resp.extend_from_slice(&[btn, 0, 0, 0, 0]);
                            let _ = mock_udp.send_to(&resp, peer).await;
                        }
                        MFNP_SUBCMD_ACK => {
                            ack_cnt_srv.fetch_add(1, Ordering::Relaxed);
                            let mut resp = encode_header(MFNP_TYPE_RESP, MFNP_CMD_BUTTON, seq, 0, 16).to_vec();
                            resp.extend_from_slice(&MFNP_STATUS_OK.to_be_bytes());
                            resp.extend_from_slice(&cookie.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            let _ = mock_udp.send_to(&resp, peer).await;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    });

    let profiles = vec![
        ScanProfile {
            id: "p1".to_string(),
            name: "Gray 300".to_string(),
            resolution: 300,
            source: None,
            mode: Some("Gray".to_string()),
            format: None,
            converter: None,
        },
        ScanProfile {
            id: "p2".to_string(),
            name: "ADF 300".to_string(),
            resolution: 300,
            source: Some("ADF".to_string()),
            mode: Some("Color".to_string()),
            format: None,
            converter: None,
        },
    ];

    let sane_cfg = SaneConfig {
        enabled: false, // Prove MFNP works with SANE even when WSD has sane.enabled = false!
        device: "pixma:MF220_{Ip}".to_string(),
        command: Some(fake_scanimage.to_string_lossy().into_owned()),
        args: vec![],
        format: None,
        timeout: 30,
        converters: HashMap::new(),
    };

    let mut buttons = HashMap::new();
    buttons.insert("bw".to_string(), "Gray 300".to_string());
    buttons.insert("custom2".to_string(), "ADF 300".to_string());

    let mfnp_cfg = MfnpConfig {
        enabled: true,
        host: Some("127.0.0.1".to_string()),
        port: mock_port,
        poll_interval_ms: 40,
        timeout_ms: 500,
        clients: vec![MfnpClientConfig {
            name: "TestMac".to_string(),
            host_name: Some("TestMac".to_string()),
            buttons,
        }],
    };

    let mut app_cfg = test_app_config(
        "127.0.0.1",
        5000,
        out_dir.path().to_string_lossy().into_owned(),
        profiles.clone(),
    );
    app_cfg.sane = Some(sane_cfg.clone());
    let app_cfg = Arc::new(app_cfg);

    let cancel = CancellationToken::new();
    let sane_scanner = Arc::new(SaneScanner::new(Some(sane_cfg.clone())));
    let converter = ImageConverterService::from_current_dir();
    let wsd_scanner: Arc<dyn ScanExecutor> = Arc::new(WsScanner::new(
        SoapHttpClient::new().unwrap(),
        Arc::clone(&sane_scanner),
        converter.clone(),
        app_cfg.clone(),
    ));
    let sane_backend: Arc<dyn ScanExecutor> = Arc::new(SaneScannerBackend::new(
        Arc::clone(&sane_scanner),
        converter,
        Some(sane_cfg),
    ));

    let repo = Arc::new(DeviceRepository::new());
    let (scan_job_manager, scan_job_rx) =
        ScanJobManager::new(app_cfg, repo, wsd_scanner, cancel.clone());
    let job_task = tokio::spawn(Arc::clone(&scan_job_manager).run_processor(scan_job_rx));

    let starter: Arc<dyn DirectScanJobStarter> = scan_job_manager.clone();
    let mfnp_task = tokio::spawn(run_mfnp(
        mfnp_cfg,
        profiles,
        starter,
        sane_backend,
        cancel.clone(),
    ));

    // Wait for 1 flatbed page (B&W button) + 2 ADF batch pages (Custom 2 button) = 3 output files
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if std::fs::read_dir(out_dir.path()).unwrap().count() == 3
            || tokio::time::Instant::now() >= deadline
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert_eq!(std::fs::read_dir(out_dir.path()).unwrap().count(), 3);
    assert_eq!(ack_count.load(Ordering::Relaxed), 2);
    assert_eq!(*registered_names.lock().unwrap(), vec!["TestMac".to_string()]);

    let sane_calls = std::fs::read_to_string(&calls_log).unwrap();
    assert!(sane_calls.contains("--device pixma:MF220_127.0.0.1"), "calls: {sane_calls}");
    assert!(sane_calls.contains("--mode Gray"), "calls: {sane_calls}");
    assert!(sane_calls.contains("--source Automatic Document Feeder"), "calls: {sane_calls}");

    // Graceful shutdown must send sub=0x0000 unregister with the assigned cookie
    cancel.cancel();
    mfnp_task.await.unwrap().unwrap();
    job_task.await.unwrap();
    mock_cancel.cancel();
    let _ = mock_task.await;

    assert_eq!(*unregister_cookies.lock().unwrap(), vec![0x0000_fa42]);
}
