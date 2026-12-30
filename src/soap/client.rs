use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use tracing::trace;

use super::mtom::{SoapMessageResponse, parse_soap_response};
use super::{check_fault, create_response};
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
        action: &str,
        request_xml: &str,
        timeout: Option<Duration>,
        allow_empty_response: bool,
    ) -> Result<SoapMessageResponse> {
        let mut parsed = self
            .send_raw(address, action, request_xml, timeout, allow_empty_response)
            .await?;
        let doc = roxmltree::Document::parse(&parsed.envelope_xml)
            .context("Failed to parse SOAP response XML")?;
        check_fault(&doc).map_err(|e| anyhow::Error::new(*e))?;
        Ok(SoapMessageResponse {
            envelope_xml: parsed.envelope_xml,
            attachments: std::mem::take(&mut parsed.attachments),
        })
    }

    /// Sends a SOAP 1.2 request, checks for SOAP Faults, and invokes `parse` on the single parsed
    /// XML [`roxmltree::Document`] plus mutable MTOM attachments (avoiding redundant XML parses
    /// and multi-MB attachment copies).
    pub async fn send_and_parse<T>(
        &self,
        address: &str,
        action: &str,
        request_xml: &str,
        timeout: Option<Duration>,
        allow_empty_response: bool,
        parse: impl FnOnce(&roxmltree::Document<'_>, &mut HashMap<String, Vec<u8>>) -> Result<T>,
    ) -> Result<T> {
        let mut parsed = self
            .send_raw(address, action, request_xml, timeout, allow_empty_response)
            .await?;
        let doc = roxmltree::Document::parse(&parsed.envelope_xml)
            .context("Failed to parse SOAP response XML")?;
        check_fault(&doc).map_err(|e| anyhow::Error::new(*e))?;
        parse(&doc, &mut parsed.attachments)
    }

    async fn send_raw(
        &self,
        address: &str,
        action: &str,
        request_xml: &str,
        timeout: Option<Duration>,
        allow_empty_response: bool,
    ) -> Result<SoapMessageResponse> {
        trace!(address, xml = request_xml, "SOAP request");

        let content_type_header = build_soap_content_type(action);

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

        if !status.is_success() {
            // Still check for a SOAP Fault body before returning a generic HTTP error.
            if let Ok(doc) = roxmltree::Document::parse(&parsed.envelope_xml) {
                check_fault(&doc).map_err(|e| anyhow::Error::new(*e))?;
            }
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

fn build_soap_content_type(action: &str) -> HeaderValue {
    if !action.is_empty()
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
