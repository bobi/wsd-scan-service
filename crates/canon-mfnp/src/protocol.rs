use std::net::Ipv4Addr;

use anyhow::{Result, bail};

pub const MFNP_MAGIC: [u8; 4] = *b"MFNP";
pub const MFNP_HEADER_LEN: usize = 16;

pub const MFNP_TYPE_REQ: u8 = 0x02;
pub const MFNP_TYPE_RESP: u8 = 0x82;

pub const MFNP_CMD_DISCOVER: u8 = 0x01;
pub const MFNP_CMD_BUTTON: u8 = 0x32;

pub const MFNP_SUBCMD_UNREGISTER: u16 = 0x0000;
pub const MFNP_SUBCMD_REGISTER: u16 = 0x0001;
pub const MFNP_SUBCMD_POLL: u16 = 0x0002;
pub const MFNP_SUBCMD_ACK: u16 = 0x0005;

pub const MFNP_STATUS_OK: u32 = 0x0000_0000;
pub const MFNP_STATUS_BUSY: u32 = 0x0000_0003;
pub const MFNP_STATUS_BUTTON: u32 = 0x0000_8000;

pub const MFNP_EVENT_TYPE_SCAN: u32 = 0x0000_0004;

const MFNP_BUTTON_HEADER_LEN: usize = 80;
const MFNP_HOST_FIELD_LEN: usize = 64;
const MFNP_REGISTER_EXTRA_LEN: usize = 195;
const MFNP_POLL_EXTRA_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoverResponse {
    pub seq: u32,
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
}

impl DiscoverResponse {
    pub fn mac_string(&self) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5]
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ButtonResponse {
    pub seq: u32,
    pub status: u32,
    pub cookie: u32,
    pub event_type: u32,
    pub button_code: Option<u8>,
}

pub fn encode_header(
    pkt_type: u8,
    cmd: u8,
    seq: u32,
    session_id: u16,
    body_len: u32,
) -> [u8; MFNP_HEADER_LEN] {
    let mut hdr = [0u8; MFNP_HEADER_LEN];
    hdr[0..4].copy_from_slice(&MFNP_MAGIC);
    hdr[4] = pkt_type;
    hdr[5] = cmd;
    hdr[6..10].copy_from_slice(&seq.to_be_bytes());
    hdr[10..12].copy_from_slice(&session_id.to_be_bytes());
    hdr[12..16].copy_from_slice(&body_len.to_be_bytes());
    hdr
}

pub fn encode_discover(seq: u32) -> Vec<u8> {
    encode_header(MFNP_TYPE_REQ, MFNP_CMD_DISCOVER, seq, 0, 0).to_vec()
}

pub fn encode_button_reset(seq: u32, cookie: u32, host_name: &str) -> Vec<u8> {
    encode_button_cmd(seq, MFNP_SUBCMD_UNREGISTER, cookie, host_name, &[])
}

pub fn encode_button_register(seq: u32, host_name: &str, display_name: &str) -> Vec<u8> {
    let mut extra = [0u8; MFNP_REGISTER_EXTRA_LEN];
    let name_bytes = display_name.as_bytes();
    let copy_len = name_bytes.len().min(MFNP_REGISTER_EXTRA_LEN - 1);
    extra[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
    encode_button_cmd(seq, MFNP_SUBCMD_REGISTER, 0, host_name, &extra)
}

pub fn encode_button_poll(seq: u32, cookie: u32, host_name: &str, timestamp_14: &str) -> Vec<u8> {
    let mut extra = [0u8; MFNP_POLL_EXTRA_LEN];
    let ts_bytes = timestamp_14.as_bytes();
    let copy_len = ts_bytes.len().min(14);
    extra[..copy_len].copy_from_slice(&ts_bytes[..copy_len]);
    encode_button_cmd(seq, MFNP_SUBCMD_POLL, cookie, host_name, &extra)
}

pub fn encode_button_ack(seq: u32, cookie: u32, host_name: &str) -> Vec<u8> {
    encode_button_cmd(seq, MFNP_SUBCMD_ACK, cookie, host_name, &[])
}

fn encode_button_cmd(
    seq: u32,
    subcmd: u16,
    cookie: u32,
    host_name: &str,
    extra: &[u8],
) -> Vec<u8> {
    let body_len = (MFNP_BUTTON_HEADER_LEN + extra.len()) as u32;
    let mut buf = Vec::with_capacity(MFNP_HEADER_LEN + body_len as usize);
    buf.extend_from_slice(&encode_header(
        MFNP_TYPE_REQ,
        MFNP_CMD_BUTTON,
        seq,
        0,
        body_len,
    ));
    buf.extend_from_slice(&subcmd.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&cookie.to_be_bytes());

    let mut host_field = [0u8; MFNP_HOST_FIELD_LEN];
    let name_bytes = host_name.as_bytes();
    let copy_len = name_bytes.len().min(MFNP_HOST_FIELD_LEN - 1);
    host_field[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
    buf.extend_from_slice(&host_field);

    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&(extra.len() as u32).to_be_bytes());
    buf.extend_from_slice(extra);
    buf
}

pub fn decode_discover_response(buf: &[u8]) -> Result<DiscoverResponse> {
    let (seq, body) = parse_response_frame(buf, MFNP_CMD_DISCOVER)?;
    if body.len() < 16 {
        bail!(
            "MFNP discover response body too short ({} bytes)",
            body.len()
        );
    }
    let mac = [body[6], body[7], body[8], body[9], body[10], body[11]];
    let ip = Ipv4Addr::new(body[12], body[13], body[14], body[15]);
    Ok(DiscoverResponse { seq, mac, ip })
}

pub fn decode_button_response(buf: &[u8]) -> Result<ButtonResponse> {
    let (seq, body) = parse_response_frame(buf, MFNP_CMD_BUTTON)?;
    if body.len() < 16 {
        bail!("MFNP button response body too short ({} bytes)", body.len());
    }
    let status = read_be_u32(body, 0);
    let cookie = read_be_u32(body, 4);
    let event_len = read_be_u32(body, 8) as usize;
    let event_type = read_be_u32(body, 12);

    let button_code = if status == MFNP_STATUS_BUTTON && event_len >= 1 && body.len() >= 17 {
        let code = body[16];
        if code != 0 { Some(code) } else { None }
    } else {
        None
    };

    Ok(ButtonResponse {
        seq,
        status,
        cookie,
        event_type,
        button_code,
    })
}

pub(crate) fn read_be_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn parse_response_frame(buf: &[u8], expected_cmd: u8) -> Result<(u32, &[u8])> {
    if buf.len() < MFNP_HEADER_LEN {
        bail!("MFNP packet shorter than header ({} bytes)", buf.len());
    }
    if buf[0..4] != MFNP_MAGIC {
        bail!("Invalid MFNP magic");
    }
    if buf[4] != MFNP_TYPE_RESP {
        bail!("Unexpected MFNP packet type 0x{:02x}", buf[4]);
    }
    if buf[5] != expected_cmd {
        bail!(
            "Unexpected MFNP command 0x{:02x} (expected 0x{:02x})",
            buf[5],
            expected_cmd
        );
    }
    let seq = read_be_u32(buf, 6);
    let body_len = read_be_u32(buf, 12) as usize;
    let end = MFNP_HEADER_LEN + body_len;
    if buf.len() < end {
        bail!(
            "MFNP packet truncated: header declares {} body bytes, got {}",
            body_len,
            buf.len() - MFNP_HEADER_LEN
        );
    }
    Ok((seq, &buf[MFNP_HEADER_LEN..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_packets_matching_canon_mf220_wire_capture() {
        let disc = encode_discover(1);
        assert_eq!(
            disc,
            vec![
                0x4d, 0x46, 0x4e, 0x50, 0x02, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00,
            ]
        );

        let reset = encode_button_reset(2, 0, "CA-BARDASHEVSKIY-A");
        assert_eq!(reset.len(), 16 + 80);
        assert_eq!(
            &reset[0..16],
            &[
                0x4d, 0x46, 0x4e, 0x50, 0x02, 0x32, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x50,
            ]
        );
        assert_eq!(
            &reset[16..24],
            &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(&reset[24..42], b"CA-BARDASHEVSKIY-A");
        assert!(reset[42..96].iter().all(|&b| b == 0));

        let reg = encode_button_register(3, "CA-BARDASHEVSKIY-A", "CA-BARDASHEVSKIY-A");
        assert_eq!(reg.len(), 16 + 275);
        assert_eq!(&reg[12..16], &[0x00, 0x00, 0x01, 0x13]); // body_len = 275
        assert_eq!(&reg[16..18], &[0x00, 0x01]); // subcmd = 0x0001
        assert_eq!(&reg[92..96], &[0x00, 0x00, 0x00, 0xc3]); // extra_len = 195
        assert_eq!(&reg[96..114], b"CA-BARDASHEVSKIY-A");
        assert!(reg[114..].iter().all(|&b| b == 0));

        let poll = encode_button_poll(11, 0x0000_fa42, "CA-BARDASHEVSKIY-A", "20261229232747");
        assert_eq!(poll.len(), 16 + 96);
        assert_eq!(&poll[12..16], &[0x00, 0x00, 0x00, 0x60]); // body_len = 96
        assert_eq!(
            &poll[16..24],
            &[0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0xfa, 0x42]
        );
        assert_eq!(&poll[92..96], &[0x00, 0x00, 0x00, 0x10]); // extra_len = 16
        assert_eq!(&poll[96..112], b"20261229232747\0\0");

        let ack = encode_button_ack(8, 0x0000_fa42, "CA-BARDASHEVSKIY-A");
        assert_eq!(ack.len(), 16 + 80);
        assert_eq!(
            &ack[16..24],
            &[0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0xfa, 0x42]
        );
    }

    #[test]
    fn decodes_discover_idle_busy_and_button_responses_from_canon_capture() {
        let disc_pkt = [
            0x4d, 0x46, 0x4e, 0x50, 0x82, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x10, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x74, 0xc6, 0x3b, 0x8e, 0x2f, 0xfc,
            0xc0, 0xa8, 0x08, 0x14,
        ];
        let disc = decode_discover_response(&disc_pkt).unwrap();
        assert_eq!(disc.seq, 1);
        assert_eq!(disc.mac_string(), "74:c6:3b:8e:2f:fc");
        assert_eq!(disc.ip, Ipv4Addr::new(192, 168, 8, 20));

        // Idle poll reply
        let idle_pkt = [
            0x4d, 0x46, 0x4e, 0x50, 0x82, 0x32, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfa, 0x42, 0x00, 0x00, 0x00, 0x05,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let idle = decode_button_response(&idle_pkt).unwrap();
        assert_eq!(idle.status, MFNP_STATUS_OK);
        assert_eq!(idle.cookie, 0x0000_fa42);
        assert_eq!(idle.button_code, None);

        // Busy reply while scanning
        let busy_pkt = [
            0x4d, 0x46, 0x4e, 0x50, 0x82, 0x32, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x15, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0xfa, 0x42, 0x00, 0x00, 0x00, 0x05,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let busy = decode_button_response(&busy_pkt).unwrap();
        assert_eq!(busy.status, MFNP_STATUS_BUSY);
        assert_eq!(busy.button_code, None);

        // Button press reply (B&W Scan = 0x02)
        let btn_pkt = [
            0x4d, 0x46, 0x4e, 0x50, 0x82, 0x32, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x15, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0xfa, 0x42, 0x00, 0x00, 0x00, 0x05,
            0x00, 0x00, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        let btn = decode_button_response(&btn_pkt).unwrap();
        assert_eq!(btn.seq, 7);
        assert_eq!(btn.status, MFNP_STATUS_BUTTON);
        assert_eq!(btn.cookie, 0x0000_fa42);
        assert_eq!(btn.event_type, MFNP_EVENT_TYPE_SCAN);
        assert_eq!(btn.button_code, Some(2));
    }
}
