use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use roxmltree::Node;
use tracing::debug;

use crate::wsd::xop;

#[derive(Debug, Clone)]
pub struct SoapMessageResponse {
    pub envelope_xml: String,
    pub attachments: HashMap<String, Vec<u8>>,
}

pub fn parse_soap_response(content: &[u8], content_type: Option<&str>) -> Result<SoapMessageResponse> {
    if content.is_empty() {
        bail!("Empty SOAP response");
    }

    if let Some(ct) = content_type
        && ct.trim_start().to_ascii_lowercase().starts_with("multipart/")
    {
        return parse_multipart(content, ct);
    }

    let charset = content_type.and_then(|ct| extract_header_param(ct, "charset"));
    let xml = decode_xml_bytes_with_charset(content, charset.as_deref())?;

    Ok(SoapMessageResponse {
        envelope_xml: xml,
        attachments: HashMap::new(),
    })
}

pub fn extract_binary_data(
    container: Node<'_, '_>,
    attachments: &mut HashMap<String, Vec<u8>>,
) -> Result<Option<Vec<u8>>> {
    if let Some(include) = container
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Include" && n.tag_name().namespace() == Some(xop::NS))
    {
        let href = include
            .attribute("href")
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow::anyhow!("xop:Include element is missing an href attribute"))?;

        let raw_cid = if href.len() >= 4 && href[..4].eq_ignore_ascii_case("cid:") {
            &href[4..]
        } else {
            href
        };
        let decoded = percent_decode(raw_cid);
        let cid = trim_angle_brackets(&decoded);

        return attachments.remove(cid).map(Some).ok_or_else(|| {
            let available: Vec<&str> = attachments.keys().map(String::as_str).collect();
            anyhow::anyhow!(
                "MTOM attachment not found for Content-ID '{cid}' (available: {available:?})"
            )
        });
    }

    let inline = container.text().map(str::trim).unwrap_or("");
    if inline.is_empty() {
        return Ok(None);
    }

    let cleaned: String = inline.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = BASE64
        .decode(cleaned)
        .context("Failed to decode inline Base64 ScanData")?;
    Ok(Some(bytes))
}

fn parse_multipart(content: &[u8], content_type: &str) -> Result<SoapMessageResponse> {
    let boundary = extract_header_param(content_type, "boundary")
        .filter(|b| !b.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Multipart SOAP response is missing a boundary parameter"))?;

    let start_id = extract_header_param(content_type, "start")
        .map(|s| trim_angle_brackets(&s).to_string())
        .filter(|s| !s.is_empty());

    let parts = split_multipart(content, &boundary)?;
    debug!(
        content_type,
        boundary = %boundary,
        start_id = ?start_id,
        parts_count = parts.len(),
        part_cids = ?parts.iter().map(|p| p.content_id.as_deref()).collect::<Vec<_>>(),
        "Parsed MTOM multipart response"
    );
    if parts.is_empty() {
        bail!("Multipart SOAP response contains no parts");
    }

    let mut root_part: Option<MimePart> = None;
    let mut attachments = HashMap::new();

    for (idx, part) in parts.into_iter().enumerate() {
        let is_root = match (&start_id, &part.content_id) {
            (Some(s), Some(cid)) if cid == s => true,
            // Per RFC 2387 §3.2 and DPWS R0039, when `start` is omitted the first part is the root.
            (None, _) if idx == 0 => true,
            _ => false,
        };

        if is_root && root_part.is_none() {
            root_part = Some(part);
        } else if let Some(cid) = part.content_id {
            attachments.insert(cid, part.body);
        } else if root_part.is_none() && start_id.is_none() {
            root_part = Some(part);
        }
    }

    let root = root_part.ok_or_else(|| anyhow::anyhow!("Multipart SOAP response has no root XML part"))?;
    let root_charset = root
        .content_type
        .as_deref()
        .and_then(|ct| extract_header_param(ct, "charset"));
    let envelope_xml = decode_xml_bytes_with_charset(&root.body, root_charset.as_deref())?;

    Ok(SoapMessageResponse {
        envelope_xml,
        attachments,
    })
}

struct MimePart {
    content_id: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

struct BoundaryMatch {
    /// Start index of the `"--boundary"` token (after any preceding line break).
    delim_start: usize,
    /// Index of the first byte of the part body (right after trailing LWSP + line break).
    content_start: usize,
    /// True if this is the closing `"--boundary--"` delimiter.
    is_closing: bool,
}

fn find_boundary_matches(data: &[u8], boundary: &str) -> Vec<BoundaryMatch> {
    let delimiter = format!("--{boundary}");
    let delim = delimiter.as_bytes();
    let mut matches = Vec::new();
    if delim.len() > data.len() {
        return matches;
    }

    let mut offset = 0;
    while offset + delim.len() <= data.len() {
        let Some(rel) = find_subslice(&data[offset..], delim) else {
            break;
        };
        let pos = offset + rel;
        offset = pos + 1;

        let at_line_start = pos == 0 || data[pos - 1] == b'\n';
        let after = pos + delim.len();

        if data.get(after..after + 2) == Some(b"--") {
            let rest = after + 2;
            // Closing "--boundary--" may be followed by any RFC 2046 epilogue or trailing bytes,
            // and some scanners (e.g. Canon MF220) omit the CRLF before it.
            matches.push(BoundaryMatch {
                delim_start: pos,
                content_start: rest,
                is_closing: true,
            });
            offset = rest;
            continue;
        }

        // Skip optional trailing LWSP (SP / HTAB) followed by CRLF or LF.
        let mut rest = after;
        while matches!(data.get(rest), Some(b' ' | b'\t')) {
            rest += 1;
        }
        let content_start = if data.get(rest..rest + 2) == Some(b"\r\n") {
            rest + 2
        } else if data.get(rest) == Some(&b'\n') {
            rest + 1
        } else {
            continue;
        };

        if !at_line_start && !starts_with_mime_header(&data[content_start..]) {
            continue;
        }

        matches.push(BoundaryMatch {
            delim_start: pos,
            content_start,
            is_closing: false,
        });
        offset = content_start;
    }

    matches
}

fn starts_with_mime_header(slice: &[u8]) -> bool {
    let line_end = slice
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .unwrap_or(slice.len());
    let line = &slice[..line_end];
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    colon > 0
        && line[..colon]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
}

fn split_multipart(data: &[u8], boundary: &str) -> Result<Vec<MimePart>> {
    let matches = find_boundary_matches(data, boundary);
    let mut parts = Vec::new();

    for window in matches.windows(2) {
        if window[0].is_closing {
            break;
        }

        let part_start = window[0].content_start;
        // Strip the single CRLF or LF belonging to the next boundary delimiter.
        let mut part_end = window[1].delim_start;
        if part_end >= part_start + 2 && &data[part_end - 2..part_end] == b"\r\n" {
            part_end -= 2;
        } else if part_end > part_start && data[part_end - 1] == b'\n' {
            part_end -= 1;
        }

        if part_end <= part_start {
            continue;
        }

        parts.push(parse_mime_part(&data[part_start..part_end])?);
    }

    Ok(parts)
}

fn unfold_headers(header_text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw_line in header_text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        let is_known_header = trimmed
            .split_once(':')
            .is_some_and(|(name, _)| {
                let n = name.trim();
                n.eq_ignore_ascii_case("Content-Type")
                    || n.eq_ignore_ascii_case("Content-ID")
                    || n.eq_ignore_ascii_case("Content-Transfer-Encoding")
            });
        if (line.starts_with(' ') || line.starts_with('\t'))
            && !is_known_header
            && let Some(prev) = lines.last_mut()
        {
            prev.push(' ');
            prev.push_str(trimmed);
        } else if !trimmed.is_empty() {
            lines.push(trimmed.to_string());
        }
    }
    lines
}

fn parse_mime_part(slice: &[u8]) -> Result<MimePart> {
    let (header_end, body_start) = find_header_body_split(slice)
        .ok_or_else(|| anyhow::anyhow!("Malformed MIME part: missing header separator"))?;

    let header_text = String::from_utf8_lossy(&slice[..header_end]);
    let mut content_type = None;
    let mut content_id = None;
    let mut transfer_encoding = None;

    for line in unfold_headers(&header_text) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();

        if name.eq_ignore_ascii_case("Content-Type") {
            content_type = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("Content-ID") {
            content_id = Some(trim_angle_brackets(value).to_string());
        } else if name.eq_ignore_ascii_case("Content-Transfer-Encoding") {
            transfer_encoding = Some(value.to_string());
        }
    }

    let body_slice = &slice[body_start..];
    let body = if transfer_encoding
        .as_deref()
        .is_some_and(|e| e.eq_ignore_ascii_case("base64"))
    {
        let text: String = String::from_utf8_lossy(body_slice)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        BASE64
            .decode(text)
            .context("Failed to decode base64 MIME part")?
    } else {
        body_slice.to_vec()
    };

    Ok(MimePart {
        content_id,
        content_type,
        body,
    })
}

fn find_header_body_split(data: &[u8]) -> Option<(usize, usize)> {
    let crlf = find_subslice(data, b"\r\n\r\n");
    let lf = find_subslice(data, b"\n\n");

    match (crlf, lf) {
        (Some(c), Some(l)) if c < l => Some((c, c + 4)),
        (Some(c), None) => Some((c, c + 4)),
        (_, Some(l)) => Some((l, l + 2)),
        (None, None) => None,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    if needle.len() > haystack.len() {
        return None;
    }
    let last_start = haystack.len() - needle.len();
    let mut offset = 0;
    while offset <= last_start {
        let rel = haystack[offset..=last_start]
            .iter()
            .position(|&b| b == first)?;
        let pos = offset + rel;
        if haystack[pos + 1..pos + needle.len()] == *rest {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

/// Extracts a named RFC 2045 parameter from a `Content-Type` header, respecting quoted strings
/// and backslash escapes (e.g. `start-info="application/soap+xml; action=\"...\""`).
pub(crate) fn extract_header_param(header: &str, name: &str) -> Option<String> {
    let bytes = header.as_bytes();
    let mut i = 0;

    // Skip media type up to the first unquoted ';'
    while i < bytes.len() && bytes[i] != b';' {
        i += 1;
    }

    while i < bytes.len() {
        // Advance past ';' and whitespace
        while i < bytes.len() && matches!(bytes[i], b';' | b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        // Parse parameter name
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b';' {
            i += 1;
        }
        let key = header[key_start..i].trim();

        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='

        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }

        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1; // skip opening '"'
            let mut unescaped = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    unescaped.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1; // skip closing '"'
                    break;
                } else {
                    // Copy UTF-8 char cleanly
                    let ch = header[i..].chars().next().unwrap();
                    unescaped.push(ch);
                    i += ch.len_utf8();
                }
            }
            // Skip any trailing whitespace until next ';'
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
            unescaped
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
            header[val_start..i].trim().to_string()
        };

        if key.eq_ignore_ascii_case(name) {
            return Some(value);
        }
    }

    None
}

fn trim_angle_brackets(value: &str) -> &str {
    let v = value.trim();
    v.strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(v)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decodes UTF-8 (with or without BOM) or UTF-16 LE/BE XML payloads into a UTF-8 `String`.
pub(crate) fn decode_xml_bytes(bytes: &[u8]) -> Result<String> {
    decode_xml_bytes_with_charset(bytes, None)
}

pub(crate) fn decode_xml_bytes_with_charset(bytes: &[u8], charset: Option<&str>) -> Result<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Ok(String::from_utf8(rest.to_vec())?);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16(rest, true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16(rest, false);
    }

    if let Some(cs) = charset.map(|c| c.trim().to_ascii_lowercase()) {
        match cs.as_str() {
            "utf-16le" | "utf16le" => return decode_utf16(bytes, true),
            "utf-16be" | "utf16be" => return decode_utf16(bytes, false),
            "utf-16" | "utf16" => {
                // Detect endianness from leading ASCII char (e.g. '<' or whitespace)
                let little_endian = bytes.len() >= 2 && bytes[0] != 0 && bytes[1] == 0;
                return decode_utf16(bytes, little_endian);
            }
            _ => {}
        }
    }

    // Strip any trailing NUL padding (e.g. from buggy UDP/SOAP implementations)
    let trimmed = match bytes.iter().rposition(|&b| b != 0) {
        Some(idx) => &bytes[..=idx],
        None => &[],
    };
    Ok(String::from_utf8(trimmed.to_vec())?)
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> Result<String> {
    if !bytes.len().is_multiple_of(2) {
        bail!("Truncated UTF-16 XML payload (odd byte length: {})", bytes.len());
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| {
            if little_endian {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    Ok(String::from_utf16(&units)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soap::{body_element, find_child};
    use crate::wsd::scan;

    #[test]
    fn mtom_parser_extracts_binary_attachment_with_percent_encoded_cid() {
        // Includes mid-line "--MIME_boundary_123" inside binary data to verify RFC 2046 line-start boundary matching
        let mut jpeg_bytes = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        jpeg_bytes.extend_from_slice(b"X--MIME_boundary_123Y");
        jpeg_bytes.extend_from_slice(&[0x0D, 0x0A, 0xFF, 0xD9]);

        let boundary = "MIME_boundary_123";
        let soap_xml = r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                          xmlns:xop="http://www.w3.org/2004/08/xop/include">
              <env:Body>
                <wscn:RetrieveImageResponse>
                  <wscn:ScanData><xop:Include href=" Cid:img%40scanner.local " /></wscn:ScanData>
                </wscn:RetrieveImageResponse>
              </env:Body>
            </env:Envelope>"#;

        let mut raw = Vec::new();
        // Trailing LWSP after boundary + folded Content-Type header
        raw.extend_from_slice(format!("--{boundary}  \t\r\n").as_bytes());
        raw.extend_from_slice(
            b"Content-Type: application/xop+xml;\r\n charset=utf-8;\r\n type=\"application/soap+xml\"\r\n",
        );
        raw.extend_from_slice(b"Content-ID: <root@scanner.local>\r\n\r\n");
        raw.extend_from_slice(soap_xml.as_bytes());
        raw.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        raw.extend_from_slice(b"Content-Type: image/jpeg\r\n");
        raw.extend_from_slice(b"Content-Transfer-Encoding: binary\r\n");
        raw.extend_from_slice(b"Content-ID: <img@scanner.local>\r\n\r\n");
        raw.extend_from_slice(&jpeg_bytes);
        raw.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        // Quoted start-info containing embedded semicolon & escaped quotes before boundary
        let ct = format!(
            r#"multipart/related; type="application/xop+xml"; start-info="application/soap+xml; start=\"<fake>\"; action=\"http://example.org\""; start="<root@scanner.local>"; boundary="{boundary}""#
        );
        let mut parsed = parse_soap_response(&raw, Some(&ct)).unwrap();
        let doc = roxmltree::Document::parse(&parsed.envelope_xml).unwrap();
        let body = body_element(&doc).unwrap();
        let scan_data = find_child(body, scan::NS, "RetrieveImageResponse")
            .and_then(|r| find_child(r, scan::NS, "ScanData"))
            .unwrap();

        let extracted = extract_binary_data(scan_data, &mut parsed.attachments)
            .unwrap()
            .unwrap();
        assert_eq!(extracted, jpeg_bytes);
    }

    #[test]
    fn mtom_parser_falls_back_to_inline_base64() {
        let expected = vec![1u8, 2, 3, 4, 5];
        let xml = format!(
            r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                             xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                 <env:Body>
                   <wscn:RetrieveImageResponse>
                     <wscn:ScanData>{}</wscn:ScanData>
                   </wscn:RetrieveImageResponse>
                 </env:Body>
               </env:Envelope>"#,
            BASE64.encode(&expected)
        );

        let mut parsed =
            parse_soap_response(xml.as_bytes(), Some("application/soap+xml; charset=utf-8")).unwrap();
        let doc = roxmltree::Document::parse(&parsed.envelope_xml).unwrap();
        let body = body_element(&doc).unwrap();
        let scan_data = find_child(body, scan::NS, "RetrieveImageResponse")
            .and_then(|r| find_child(r, scan::NS, "ScanData"))
            .unwrap();

        let extracted = extract_binary_data(scan_data, &mut parsed.attachments)
            .unwrap()
            .unwrap();
        assert_eq!(extracted, expected);
    }

    #[test]
    fn decode_xml_bytes_supports_utf16_bom_charset_and_rejects_odd_length() {
        let text = "<root>hello</root>";
        let mut with_bom = vec![0xFFu8, 0xFE];
        let mut bomless_le = Vec::new();
        for u in text.encode_utf16() {
            with_bom.extend_from_slice(&u.to_le_bytes());
            bomless_le.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(decode_xml_bytes(&with_bom).unwrap(), text);
        assert_eq!(
            decode_xml_bytes_with_charset(&bomless_le, Some("utf-16le")).unwrap(),
            text
        );
        assert_eq!(
            decode_xml_bytes_with_charset(&bomless_le, Some("UTF-16")).unwrap(),
            text
        );

        // Odd byte length UTF-16 must error rather than silently truncating
        bomless_le.push(0x00);
        assert!(decode_xml_bytes_with_charset(&bomless_le, Some("utf-16le")).is_err());
    }

    #[test]
    fn mtom_parser_handles_canon_closing_boundary_without_preceding_newline() {
        let jpeg_bytes = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x11, 0x22, 0xFF, 0xD9];
        let boundary = "canon_boundary";
        let soap_xml = r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                          xmlns:xop="http://www.w3.org/2004/08/xop/include">
              <env:Body>
                <wscn:RetrieveImageResponse>
                  <wscn:ScanData><xop:Include href="cid:b10609f6-03c7-11f2-8a39-f80d6068849b@" /></wscn:ScanData>
                </wscn:RetrieveImageResponse>
              </env:Body>
            </env:Envelope>"#;

        let mut raw = Vec::new();
        raw.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        raw.extend_from_slice(b"Content-Type: application/xop+xml\r\n");
        raw.extend_from_slice(b"Content-ID: <root@>\r\n\r\n");
        raw.extend_from_slice(soap_xml.as_bytes());
        // No CRLF before opening/closing boundaries (Canon MF220 quirk)
        raw.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        raw.extend_from_slice(b"Content-Type: image/jpeg\r\n");
        raw.extend_from_slice(b"Content-ID: <b10609f6-03c7-11f2-8a39-f80d6068849b@>\r\n\r\n");
        raw.extend_from_slice(&jpeg_bytes);
        raw.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

        let ct = format!(
            "multipart/related; boundary=\"{boundary}\"; type=\"application/xop+xml\"; start=\"<root@>\""
        );
        let mut parsed = parse_soap_response(&raw, Some(&ct)).unwrap();
        let doc = roxmltree::Document::parse(&parsed.envelope_xml).unwrap();
        let body = body_element(&doc).unwrap();
        let scan_data = find_child(body, scan::NS, "RetrieveImageResponse")
            .and_then(|r| find_child(r, scan::NS, "ScanData"))
            .unwrap();

        let extracted = extract_binary_data(scan_data, &mut parsed.attachments)
            .unwrap()
            .unwrap();
        assert_eq!(extracted, jpeg_bytes);
    }
}
