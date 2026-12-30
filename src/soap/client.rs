use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use tracing::trace;

use super::mtom::{SoapMessageResponse, parse_soap_response};
use super::{check_fault, create_response, header_action};
use crate::wsd::soap;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct SoapHttpClient {
    http: reqwest::Client,
}

impl SoapHttpClient {
    pub fn new() -> Result<Self> {
        let http = reqwest::Client::builder()
            .pool_idle_timeout(Duration::from_secs(120))
            .build()
            .context("Failed to build reqwest HTTP client")?;
        Ok(Self { http })
    }

    pub fn with_client(http: reqwest::Client) -> Self {
        Self { http }
    }

    pub async fn send(
        &self,
        address: &str,
        request_xml: &str,
        timeout: Option<Duration>,
        allow_empty_response: bool,
    ) -> Result<SoapMessageResponse> {
        trace!(address, xml = request_xml, "SOAP request");

        let content_type_header = build_soap_content_type(request_xml);

        let response = self
            .http
            .post(address)
            .header(CONTENT_TYPE, content_type_header)
            .header(
                ACCEPT,
                HeaderValue::from_static("application/soap+xml, multipart/related"),
            )
            .timeout(timeout.unwrap_or(DEFAULT_TIMEOUT))
            .body(request_xml.as_bytes().to_vec())
            .send()
            .await
            .with_context(|| format!("HTTP POST to {address} failed"))?;

        let status = response.status();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let body_bytes = response
            .bytes()
            .await
            .with_context(|| format!("Failed reading HTTP response body from {address}"))?;

        if body_bytes.is_empty() {
            if !status.is_success() {
                bail!("HTTP {} from {} (empty body)", status.as_u16(), address);
            }
            if allow_empty_response {
                return Ok(SoapMessageResponse {
                    envelope_xml: create_response(None, None, None),
                    attachments: HashMap::new(),
                });
            }
            bail!("Empty HTTP {} response from {}", status.as_u16(), address);
        }

        let parsed = match parse_soap_response(&body_bytes, content_type.as_deref()) {
            Ok(p) => p,
            Err(parse_err) => {
                if !status.is_success() {
                    bail!(
                        "HTTP {} from {} (non-SOAP error body, content-type: {:?})",
                        status.as_u16(),
                        address,
                        content_type
                    );
                }
                return Err(parse_err);
            }
        };

        trace!(
            address,
            status = status.as_u16(),
            attachments = parsed.attachments.len(),
            xml = %parsed.envelope_xml,
            "SOAP response"
        );

        let doc = roxmltree::Document::parse(&parsed.envelope_xml)
            .context("Failed to parse SOAP response XML")?;
        check_fault(&doc).map_err(|e| anyhow::Error::new(*e))?;

        if !status.is_success() {
            bail!(
                "HTTP {} from {} (content-type: {:?}, expected {})",
                status.as_u16(),
                address,
                content_type,
                soap::MEDIA_TYPE
            );
        }

        Ok(parsed)
    }
}

fn build_soap_content_type(request_xml: &str) -> HeaderValue {
    if let Ok(doc) = roxmltree::Document::parse(request_xml)
        && let Some(action) = header_action(&doc)
        && !action.contains('"')
        && !action.contains('\r')
        && !action.contains('\n')
        && let Ok(val) =
            HeaderValue::from_str(&format!(r#"application/soap+xml; charset=utf-8; action="{action}""#))
    {
        return val;
    }

    HeaderValue::from_static("application/soap+xml; charset=utf-8")
}
