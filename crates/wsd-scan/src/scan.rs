use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use uuid::Uuid;

use crate::soap::SoapFaultError;
use crate::soap::client::SoapHttpClient;
use crate::soap::mtom::extract_binary_data;
use crate::soap::{body_element, child_text, create_request, find_child, xml_escape};
use crate::types::{
    RetrieveImageError, RetrievedImage, RetrievedImageBytes, ScanJob, ScanTicket,
    ScannerConfiguration, format_to_extension,
};
use crate::wsd::scan;

pub const DEFAULT_SCAN_TIMEOUT: Duration = Duration::from_secs(180);

const DEFAULT_JOB_NAME: &str = "Scan Job";
const DEFAULT_JOB_USER: &str = "wsdscan";

#[derive(Clone)]
pub struct WsScanClient {
    soap: SoapHttpClient,
    timeout: Duration,
    doc_counter: Arc<AtomicU32>,
}

impl WsScanClient {
    pub fn new(soap: SoapHttpClient, timeout: Duration) -> Self {
        let timeout = if timeout.is_zero() {
            DEFAULT_SCAN_TIMEOUT
        } else {
            timeout
        };
        Self {
            soap,
            timeout,
            doc_counter: Arc::new(AtomicU32::new(1)),
        }
    }

    pub async fn get_scanner_configuration(
        &self,
        scan_service_address: &str,
    ) -> Result<Option<ScannerConfiguration>> {
        let body = "<wscn:GetScannerElementsRequest>\
            <wscn:RequestedElements>\
                <wscn:Name>wscn:ScannerConfiguration</wscn:Name>\
            </wscn:RequestedElements>\
        </wscn:GetScannerElementsRequest>";
        let request = create_request(
            scan::action::GET_SCANNER_ELEMENTS,
            scan_service_address,
            Some(body),
            None,
            &[("wscn", scan::NS)],
        );

        self.soap
            .send_and_parse(
                scan_service_address,
                scan::action::GET_SCANNER_ELEMENTS,
                &request,
                Some(self.timeout),
                false,
                |doc, _| parse_scanner_configuration_doc(doc),
            )
            .await
    }

    pub async fn create_scan_job(
        &self,
        scan_service_address: &str,
        scan_identifier: &str,
        destination_token: &str,
        ticket: &ScanTicket,
    ) -> Result<ScanJob> {
        let input_source_xml = ticket
            .input_source
            .as_ref()
            .map(|s| s.as_wsd_str())
            .filter(|s| !s.is_empty())
            .map(|s| format!("<wscn:InputSource>{}</wscn:InputSource>", xml_escape(s)))
            .unwrap_or_default();
        let input_size_xml = if ticket.size_auto_detect {
            "<wscn:InputSize><wscn:DocumentSizeAutoDetect>true</wscn:DocumentSizeAutoDetect></wscn:InputSize>"
        } else {
            ""
        };

        // Element order follows the WSD Scan XSD (DocumentParametersType sequence)
        let body = format!(
            "<wscn:CreateScanJobRequest>\
                <wscn:ScanIdentifier>{scan_id}</wscn:ScanIdentifier>\
                <wscn:DestinationToken>{dest_tok}</wscn:DestinationToken>\
                <wscn:ScanTicket>\
                    <wscn:JobDescription>\
                        <wscn:JobName>{job_name}</wscn:JobName>\
                        <wscn:JobOriginatingUserName>{job_user}</wscn:JobOriginatingUserName>\
                    </wscn:JobDescription>\
                    <wscn:DocumentParameters>\
                        <wscn:Format>{fmt}</wscn:Format>\
                        <wscn:CompressionQualityFactor>{quality}</wscn:CompressionQualityFactor>\
                        <wscn:ImagesToTransfer>{images}</wscn:ImagesToTransfer>\
                        {input_source_xml}\
                        <wscn:ContentType>{content_type}</wscn:ContentType>\
                        {input_size_xml}\
                        <wscn:MediaSides><wscn:MediaFront><wscn:Resolution>\
                            <wscn:Width>{res}</wscn:Width><wscn:Height>{res}</wscn:Height>\
                        </wscn:Resolution></wscn:MediaFront></wscn:MediaSides>\
                    </wscn:DocumentParameters>\
                </wscn:ScanTicket>\
            </wscn:CreateScanJobRequest>",
            scan_id = xml_escape(scan_identifier),
            dest_tok = xml_escape(destination_token),
            job_name = DEFAULT_JOB_NAME,
            job_user = DEFAULT_JOB_USER,
            fmt = xml_escape(&ticket.format),
            quality = ticket.quality,
            images = ticket.images_to_transfer,
            content_type = xml_escape(&ticket.content_type),
            res = ticket.resolution,
        );

        let request = create_request(
            scan::action::CREATE_JOB,
            scan_service_address,
            Some(&body),
            None,
            &[("wscn", scan::NS)],
        );

        self.soap
            .send_and_parse(
                scan_service_address,
                scan::action::CREATE_JOB,
                &request,
                Some(self.timeout),
                false,
                |doc, _| {
                    let resp_body = body_element(doc)?;
                    let create_resp = find_child(resp_body, scan::NS, "CreateScanJobResponse")
                        .ok_or_else(|| anyhow::anyhow!("Missing CreateScanJobResponse element"))?;

                    let job_id: u32 = child_text(create_resp, scan::NS, "JobId")
                        .ok_or_else(|| anyhow::anyhow!("CreateScanJobResponse is missing JobId"))?
                        .parse()
                        .context("Invalid JobId in CreateScanJobResponse")?;

                    let job_token = child_text(create_resp, scan::NS, "JobToken")
                        .ok_or_else(|| {
                            anyhow::anyhow!("CreateScanJobResponse is missing JobToken")
                        })?;

                    let final_params = find_child(create_resp, scan::NS, "DocumentFinalParameters");
                    let images_to_transfer: u32 = final_params
                        .and_then(|p| child_text(p, scan::NS, "ImagesToTransfer"))
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "CreateScanJobResponse is missing DocumentFinalParameters/ImagesToTransfer"
                            )
                        })?
                        .parse()
                        .context("Invalid ImagesToTransfer in CreateScanJobResponse")?;

                    let document_format = final_params
                        .and_then(|p| child_text(p, scan::NS, "Format"))
                        .or_else(|| Some(ticket.format.clone()));

                    Ok(ScanJob {
                        job_id,
                        job_token,
                        images_to_transfer,
                        document_format,
                        image_converter: ticket.image_converter.clone(),
                    })
                },
            )
            .await
    }

    pub async fn cancel_scan_job(&self, scan_service_address: &str, scan_job: &ScanJob) -> Result<()> {
        let body = format!(
            "<wscn:CancelJobRequest><wscn:JobId>{}</wscn:JobId></wscn:CancelJobRequest>",
            scan_job.job_id
        );
        let request = create_request(
            scan::action::CANCEL_JOB,
            scan_service_address,
            Some(&body),
            None,
            &[("wscn", scan::NS)],
        );

        self.soap
            .send(
                scan_service_address,
                scan::action::CANCEL_JOB,
                &request,
                Some(self.timeout),
                true,
            )
            .await?;
        Ok(())
    }

    /// Retrieves the next image page in memory as raw bytes, or [`RetrievedImageBytes::NoMoreImages`].
    pub async fn retrieve_image_bytes(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
    ) -> std::result::Result<RetrievedImageBytes, RetrieveImageError> {
        let seq = self.doc_counter.fetch_add(1, Ordering::Relaxed);
        let ext = scan_job
            .document_format
            .as_deref()
            .map(format_to_extension)
            .unwrap_or("jpg");
        let document_name = format!("Scan-{}-{seq}.{ext}", scan_job.job_id);
        let body = format!(
            "<wscn:RetrieveImageRequest>\
                <wscn:JobId>{job_id}</wscn:JobId>\
                <wscn:JobToken>{job_token}</wscn:JobToken>\
                <wscn:DocumentDescription>\
                    <wscn:DocumentName>{doc_name}</wscn:DocumentName>\
                </wscn:DocumentDescription>\
            </wscn:RetrieveImageRequest>",
            job_id = scan_job.job_id,
            job_token = xml_escape(&scan_job.job_token),
            doc_name = xml_escape(&document_name),
        );
        let request = create_request(
            scan::action::RETRIEVE_IMAGE,
            scan_service_address,
            Some(&body),
            None,
            &[("wscn", scan::NS)],
        );

        let image_bytes = match self
            .soap
            .send_and_parse(
                scan_service_address,
                scan::action::RETRIEVE_IMAGE,
                &request,
                Some(self.timeout),
                false,
                |doc, attachments| {
                    let resp_body = body_element(doc)?;
                    let retrieve_resp = find_child(resp_body, scan::NS, "RetrieveImageResponse")
                        .ok_or_else(|| anyhow::anyhow!("Missing RetrieveImageResponse element"))?;
                    match find_child(retrieve_resp, scan::NS, "ScanData") {
                        Some(node) => extract_binary_data(node, attachments),
                        None => Ok(None),
                    }
                },
            )
            .await
        {
            Ok(bytes) => bytes,
            Err(err) => return classify_wsd_retrieve_error(err),
        };

        let Some(bytes) = image_bytes.filter(|b| !b.is_empty()) else {
            return Err(RetrieveImageError::Other(anyhow::anyhow!(
                "Scanner returned no image data"
            )));
        };

        Ok(RetrievedImageBytes::Bytes(bytes))
    }

    /// Retrieves the next image page and writes it to `target_path` (cleaning up on write failure).
    pub async fn retrieve_image_to_file(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
        target_path: &Path,
    ) -> std::result::Result<RetrievedImage, RetrieveImageError> {
        let bytes = match self
            .retrieve_image_bytes(scan_service_address, scan_job)
            .await?
        {
            RetrievedImageBytes::Bytes(bytes) => bytes,
            RetrievedImageBytes::NoMoreImages => return Ok(RetrievedImage::NoMoreImages),
        };

        if let Err(err) = tokio::fs::write(target_path, &bytes).await {
            let _ = tokio::fs::remove_file(target_path).await;
            return Err(RetrieveImageError::Other(anyhow::Error::new(err).context(
                format!("Failed to write retrieved image to {}", target_path.display()),
            )));
        }

        Ok(RetrievedImage::File(target_path.to_path_buf()))
    }

    /// Retrieves the next image page into a unique temporary file inside `temp_dir`; caller owns
    /// and must delete the returned file.
    pub async fn retrieve_image_to_temp(
        &self,
        scan_service_address: &str,
        scan_job: &ScanJob,
        temp_dir: &Path,
    ) -> std::result::Result<RetrievedImage, RetrieveImageError> {
        let ext = scan_job
            .document_format
            .as_deref()
            .map(format_to_extension)
            .unwrap_or("jpg");
        let path = temp_dir.join(format!("scan-wsd-image-{}.{ext}", Uuid::new_v4()));
        self.retrieve_image_to_file(scan_service_address, scan_job, &path)
            .await
    }
}

fn classify_wsd_retrieve_error(
    err: anyhow::Error,
) -> std::result::Result<RetrievedImageBytes, RetrieveImageError> {
    if let Some(fault) = err.downcast_ref::<SoapFaultError>() {
        if fault.has_subcode(scan::NS, scan::fault::CLIENT_ERROR_NO_IMAGES_AVAILABLE) {
            return Ok(RetrievedImageBytes::NoMoreImages);
        }
        if matches!(
            fault.subcode_local(),
            Some(
                scan::fault::CLIENT_ERROR_JOB_CANCELLED
                    | scan::fault::CLIENT_ERROR_JOB_CANCELED
                    | scan::fault::CLIENT_ERROR_JOB_ID_NOT_FOUND
                    | scan::fault::SERVER_ERROR_JOB_CANCELED
                    | scan::fault::SERVER_ERROR_JOB_CANCELLED
            )
        ) {
            return Err(RetrieveImageError::JobAlreadyClosed(err));
        }
    }
    Err(RetrieveImageError::Other(err))
}

#[cfg(test)]
pub(crate) fn parse_scanner_configuration(xml: &str) -> Result<Option<ScannerConfiguration>> {
    let doc = roxmltree::Document::parse(xml)
        .context("Failed to parse GetScannerElementsResponse XML")?;
    parse_scanner_configuration_doc(&doc)
}

fn parse_scanner_configuration_doc(
    doc: &roxmltree::Document<'_>,
) -> Result<Option<ScannerConfiguration>> {
    let resp_body = body_element(doc)?;
    let Some(get_resp) = find_child(resp_body, scan::NS, "GetScannerElementsResponse") else {
        return Ok(None);
    };
    let Some(elements) = find_child(get_resp, scan::NS, "ScannerElements") else {
        return Ok(None);
    };

    for elem_data in elements.children().filter(|n| {
        n.is_element()
            && n.tag_name().name() == "ElementData"
            && n.tag_name().namespace() == Some(scan::NS)
    }) {
        if elem_data
            .attribute("Valid")
            .is_some_and(|v| v.eq_ignore_ascii_case("false"))
        {
            continue;
        }
        let Some(cfg_node) = find_child(elem_data, scan::NS, "ScannerConfiguration") else {
            continue;
        };

        let platen_resolutions = find_child(cfg_node, scan::NS, "Platen")
            .and_then(|p| find_child(p, scan::NS, "PlatenResolutions"))
            .map(parse_resolutions)
            .unwrap_or_default();
        let adf_resolutions = find_child(cfg_node, scan::NS, "ADF")
            .and_then(|adf| {
                find_child(adf, scan::NS, "ADFFront")
                    .and_then(|front| find_child(front, scan::NS, "ADFResolutions"))
                    .or_else(|| find_child(adf, scan::NS, "ADFResolutions"))
            })
            .map(parse_resolutions)
            .unwrap_or_default();

        let Some(settings) = find_child(cfg_node, scan::NS, "DeviceSettings") else {
            return Ok(Some(ScannerConfiguration {
                platen_resolutions,
                adf_resolutions,
                ..ScannerConfiguration::default()
            }));
        };

        let formats_supported: Vec<String> = find_child(settings, scan::NS, "FormatsSupported")
            .map(|fs| {
                fs.children()
                    .filter(|n| {
                        n.is_element()
                            && n.tag_name().name() == "FormatValue"
                            && n.tag_name().namespace() == Some(scan::NS)
                    })
                    .filter_map(|n| n.text().map(str::trim))
                    .filter(|t| !t.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let compression_quality_range =
            find_child(settings, scan::NS, "CompressionQualityFactorSupported").and_then(|c| {
                let min = child_text(c, scan::NS, "MinValue")?.parse::<u32>().ok()?;
                let max = child_text(c, scan::NS, "MaxValue")?.parse::<u32>().ok()?;
                if min <= max {
                    Some((min, max))
                } else {
                    Some((max, min))
                }
            });

        let content_types_supported: Vec<String> =
            find_child(settings, scan::NS, "ContentTypesSupported")
                .map(|ct| {
                    ct.children()
                        .filter(|n| {
                            n.is_element()
                                && n.tag_name().name() == "ContentTypeValue"
                                && n.tag_name().namespace() == Some(scan::NS)
                        })
                        .filter_map(|n| n.text().map(str::trim))
                        .filter(|t| !t.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();

        let document_size_auto_detect_supported =
            child_text(settings, scan::NS, "DocumentSizeAutoDetectSupported").and_then(|v| {
                match v.to_ascii_lowercase().as_str() {
                    "true" | "1" => Some(true),
                    "false" | "0" => Some(false),
                    _ => None,
                }
            });

        return Ok(Some(ScannerConfiguration {
            formats_supported,
            compression_quality_range,
            content_types_supported,
            document_size_auto_detect_supported,
            platen_resolutions,
            adf_resolutions,
        }));
    }

    Ok(None)
}

fn parse_resolutions(res_node: roxmltree::Node<'_, '_>) -> Vec<u32> {
    let parse_axis = |container: &str, item: &str| -> Vec<u32> {
        find_child(res_node, scan::NS, container)
            .map(|c| {
                c.children()
                    .filter(|n| {
                        n.is_element()
                            && n.tag_name().name() == item
                            && n.tag_name().namespace() == Some(scan::NS)
                    })
                    .filter_map(|n| n.text().and_then(|t| t.trim().parse::<u32>().ok()))
                    .filter(|&dpi| dpi > 0)
                    .collect()
            })
            .unwrap_or_default()
    };

    let widths = parse_axis("Widths", "Width");
    let heights = parse_axis("Heights", "Height");

    let mut supported = match (widths.is_empty(), heights.is_empty()) {
        (false, false) => {
            let common: Vec<u32> = widths
                .iter()
                .copied()
                .filter(|w| heights.contains(w))
                .collect();
            if common.is_empty() { widths } else { common }
        }
        (false, true) => widths,
        (true, false) => heights,
        (true, true) => Vec::new(),
    };
    supported.sort_unstable();
    supported.dedup();
    supported
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{select_preferred_format, snap_resolution};

    #[test]
    fn parse_canon_scanner_configuration_extracts_formats_quality_and_auto_detect() {
        let xml = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <env:Body>
                <wscn:GetScannerElementsResponse>
                  <wscn:ScannerElements>
                    <wscn:ElementData Name="wscn:ScannerConfiguration" Valid="true">
                      <wscn:ScannerConfiguration>
                        <wscn:DeviceSettings>
                          <wscn:FormatsSupported>
                            <wscn:FormatValue>exif</wscn:FormatValue>
                          </wscn:FormatsSupported>
                          <wscn:CompressionQualityFactorSupported>
                            <wscn:MinValue>50</wscn:MinValue>
                            <wscn:MaxValue>50</wscn:MaxValue>
                          </wscn:CompressionQualityFactorSupported>
                          <wscn:ContentTypesSupported>
                            <wscn:ContentTypeValue>Text</wscn:ContentTypeValue>
                            <wscn:ContentTypeValue>Photo</wscn:ContentTypeValue>
                          </wscn:ContentTypesSupported>
                          <wscn:DocumentSizeAutoDetectSupported>false</wscn:DocumentSizeAutoDetectSupported>
                        </wscn:DeviceSettings>
                        <wscn:Platen>
                          <wscn:PlatenResolutions>
                            <wscn:Widths><wscn:Width>300</wscn:Width><wscn:Width>150</wscn:Width></wscn:Widths>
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
            </env:Envelope>
        "#;

        let cfg = parse_scanner_configuration(xml).unwrap().unwrap();
        assert_eq!(cfg.formats_supported, vec!["exif"]);
        assert_eq!(cfg.compression_quality_range, Some((50, 50)));
        assert_eq!(cfg.content_types_supported, vec!["Text", "Photo"]);
        assert_eq!(cfg.document_size_auto_detect_supported, Some(false));
        assert_eq!(cfg.platen_resolutions, vec![150, 300]);
        assert_eq!(cfg.adf_resolutions, vec![150, 300]);
        assert_eq!(snap_resolution(100, &cfg.platen_resolutions), 150);
        assert_eq!(snap_resolution(200, &cfg.platen_resolutions), 300);
        assert_eq!(snap_resolution(300, &cfg.platen_resolutions), 300);
        assert_eq!(snap_resolution(600, &cfg.platen_resolutions), 300);
        assert_eq!(snap_resolution(600, &[]), 600);
        assert_eq!(
            select_preferred_format(None, &cfg.formats_supported),
            "exif"
        );
        assert_eq!(format_to_extension("exif"), "jpg");
        assert_eq!(format_to_extension("png"), "png");
        assert_eq!(format_to_extension("tiff-single-uncompressed"), "tif");
    }
}
