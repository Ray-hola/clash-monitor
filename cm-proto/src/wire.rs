//! Binary framing for `CM-Tunnel v1` Control Stream (`/ctrl`) and Data Stream (`/tun`).

use crate::ssrf::{validate_target_with_opts, TargetAddr, ValidatedTarget};
use crate::{ProtoError, CM_PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Hard ceiling for a single Control Stream frame payload (`16 KiB`).
pub const MAX_CTRL_FRAME_BYTES: usize = 16 * 1024;

/// Hard ceiling for a Data Stream binary open header (`512` bytes).
pub const MAX_TUN_HEADER_BYTES: usize = 512;

/// Data tunnel binary header version byte (`1`).
pub const TUN_HEADER_VERSION: u8 = 0x01;
pub const TUN_CMD_TCP_CONNECT: u8 = 0x01;
pub const TUN_ATYP_IPV4: u8 = 0x01;
pub const TUN_ATYP_DOMAIN: u8 = 0x03;
pub const TUN_ATYP_IPV6: u8 = 0x04;

/// Data tunnel 2-byte server reply status codes.
pub const TUN_STATUS_OK: u8 = 0x00;
pub const TUN_STATUS_DNS_FAIL: u8 = 0x01;
pub const TUN_STATUS_POLICY_DENIED: u8 = 0x02;
pub const TUN_STATUS_CONNECT_REFUSED: u8 = 0x03;
pub const TUN_STATUS_TIMEOUT: u8 = 0x04;
pub const TUN_STATUS_INTERNAL_ERR: u8 = 0x05;

/// Control stream frame kind tags.
pub const TAG_CLIENT_HELLO: u8 = 0x01;
pub const TAG_SERVER_HELLO: u8 = 0x02;
pub const TAG_PING: u8 = 0x03;
pub const TAG_PONG: u8 = 0x04;
pub const TAG_REVOKE_SESSION: u8 = 0x05;
pub const TAG_SERVER_NOTICE: u8 = 0x06;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHello {
    pub protocol: u32,
    pub session_id: String,
    pub client_version: String,
    pub max_streams: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerHello {
    pub protocol: u32,
    pub server_version: String,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_asn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_isp: Option<String>,
    pub max_streams: u32,
    pub heartbeat_interval_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPing {
    pub seq: u64,
    pub client_mono_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPong {
    pub seq: u64,
    pub egress_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_isp: Option<String>,
    pub active_streams: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeSession {
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerNotice {
    pub code: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ip: Option<String>,
}

/// Strongly typed control stream message (`0x01..=0x06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    ClientHello(ClientHello),
    ServerHello(ServerHello),
    Ping(ControlPing),
    Pong(ControlPong),
    RevokeSession(RevokeSession),
    ServerNotice(ServerNotice),
}

impl ControlMessage {
    pub const fn tag(&self) -> u8 {
        match self {
            Self::ClientHello(_) => TAG_CLIENT_HELLO,
            Self::ServerHello(_) => TAG_SERVER_HELLO,
            Self::Ping(_) => TAG_PING,
            Self::Pong(_) => TAG_PONG,
            Self::RevokeSession(_) => TAG_REVOKE_SESSION,
            Self::ServerNotice(_) => TAG_SERVER_NOTICE,
        }
    }
}

/// Encode a single `[len:u32 BE][kind:u8][json_payload]` control frame.
pub fn encode_control_frame(msg: &ControlMessage) -> Result<Vec<u8>, ProtoError> {
    let payload = match msg {
        ControlMessage::ClientHello(v) => serde_json::to_vec(v),
        ControlMessage::ServerHello(v) => serde_json::to_vec(v),
        ControlMessage::Ping(v) => serde_json::to_vec(v),
        ControlMessage::Pong(v) => serde_json::to_vec(v),
        ControlMessage::RevokeSession(v) => serde_json::to_vec(v),
        ControlMessage::ServerNotice(v) => serde_json::to_vec(v),
    }
    .map_err(|e| ProtoError::InvalidInput(format!("serialize control frame: {e}")))?;

    let body_len = 1usize
        .checked_add(payload.len())
        .ok_or_else(|| ProtoError::InvalidInput("frame length overflow".into()))?;
    if body_len > MAX_CTRL_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: body_len,
            max: MAX_CTRL_FRAME_BYTES,
        });
    }
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    out.push(msg.tag());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decode a single control frame body (`kind` + JSON `payload`, without the 4-byte length prefix).
pub fn decode_control_body(kind: u8, payload: &[u8]) -> Result<ControlMessage, ProtoError> {
    if payload.len() + 1 > MAX_CTRL_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: payload.len() + 1,
            max: MAX_CTRL_FRAME_BYTES,
        });
    }
    match kind {
        TAG_CLIENT_HELLO => {
            let v: ClientHello = serde_json::from_slice(payload)
                .map_err(|e| ProtoError::InvalidInput(format!("invalid ClientHello: {e}")))?;
            if v.protocol != CM_PROTOCOL_VERSION
                || v.session_id.is_empty()
                || v.session_id.len() > 64
                || !v.session_id.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(ProtoError::InvalidInput(
                    "invalid ClientHello protocol or session_id".into(),
                ));
            }
            if v.max_streams == 0 {
                return Err(ProtoError::InvalidInput(
                    "ClientHello max_streams must be >= 1".into(),
                ));
            }
            Ok(ControlMessage::ClientHello(v))
        }
        TAG_SERVER_HELLO => {
            let v: ServerHello = serde_json::from_slice(payload)
                .map_err(|e| ProtoError::InvalidInput(format!("invalid ServerHello: {e}")))?;
            if v.protocol != CM_PROTOCOL_VERSION {
                return Err(ProtoError::InvalidInput(
                    "unsupported ServerHello protocol version".into(),
                ));
            }
            if v.max_streams == 0 {
                return Err(ProtoError::InvalidInput(
                    "ServerHello max_streams must be >= 1".into(),
                ));
            }
            if v.heartbeat_interval_ms == 0 {
                return Err(ProtoError::InvalidInput(
                    "ServerHello heartbeat_interval_ms must be >= 1".into(),
                ));
            }
            Ok(ControlMessage::ServerHello(v))
        }
        TAG_PING => {
            let v: ControlPing = serde_json::from_slice(payload)
                .map_err(|e| ProtoError::InvalidInput(format!("invalid Ping: {e}")))?;
            Ok(ControlMessage::Ping(v))
        }
        TAG_PONG => {
            let v: ControlPong = serde_json::from_slice(payload)
                .map_err(|e| ProtoError::InvalidInput(format!("invalid Pong: {e}")))?;
            Ok(ControlMessage::Pong(v))
        }
        TAG_REVOKE_SESSION => {
            let v: RevokeSession = serde_json::from_slice(payload)
                .map_err(|e| ProtoError::InvalidInput(format!("invalid RevokeSession: {e}")))?;
            Ok(ControlMessage::RevokeSession(v))
        }
        TAG_SERVER_NOTICE => {
            let v: ServerNotice = serde_json::from_slice(payload)
                .map_err(|e| ProtoError::InvalidInput(format!("invalid ServerNotice: {e}")))?;
            Ok(ControlMessage::ServerNotice(v))
        }
        other => Err(ProtoError::InvalidInput(format!(
            "unknown control frame tag 0x{other:02x}"
        ))),
    }
}

/// Try to pop one complete control frame from an incremental byte buffer.
/// Returns `Ok(None)` when more bytes are needed.
pub fn try_pop_control_frame(buf: &mut Vec<u8>) -> Result<Option<ControlMessage>, ProtoError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let body_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if body_len == 0 {
        return Err(ProtoError::InvalidInput("empty control frame (len=0)".into()));
    }
    if body_len > MAX_CTRL_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: body_len,
            max: MAX_CTRL_FRAME_BYTES,
        });
    }
    let total = 4 + body_len;
    if buf.len() < total {
        return Ok(None);
    }
    let kind = buf[4];
    let msg = decode_control_body(kind, &buf[5..total])?;
    buf.drain(..total);
    Ok(Some(msg))
}

/// Write a framed control message to an async writer.
pub async fn write_control_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ControlMessage,
) -> Result<(), ProtoError> {
    let frame = encode_control_frame(msg)?;
    writer
        .write_all(&frame)
        .await
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| ProtoError::Io(e.to_string()))
}

/// Read one framed control message incrementally from an async reader.
pub async fn read_control_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ControlMessage, ProtoError> {
    let mut hdr = [0u8; 4];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| ProtoError::UnexpectedEof(e.to_string()))?;
    let body_len = u32::from_be_bytes(hdr) as usize;
    if body_len == 0 {
        return Err(ProtoError::InvalidInput("empty control frame".into()));
    }
    if body_len > MAX_CTRL_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: body_len,
            max: MAX_CTRL_FRAME_BYTES,
        });
    }
    let mut body = vec![0u8; body_len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|e| ProtoError::UnexpectedEof(e.to_string()))?;
    decode_control_body(body[0], &body[1..])
}

/// Binary open request sent at the start of every Data Tunnel stream (`/tun`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunOpenRequest {
    pub target: ValidatedTarget,
    pub flags: u8,
}

/// Encode `TunOpenRequest` into compact binary wire format (`<= 261` bytes).
pub fn encode_tun_open(req: &TunOpenRequest) -> Result<Vec<u8>, ProtoError> {
    if req.target.port == 0 {
        return Err(ProtoError::InvalidTarget("port must be 1..=65535".into()));
    }
    let mut out = Vec::with_capacity(64);
    out.push(TUN_HEADER_VERSION);
    out.push(TUN_CMD_TCP_CONNECT);
    match &req.target.addr {
        TargetAddr::Ipv4(v4) => {
            out.push(TUN_ATYP_IPV4);
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        TargetAddr::Ipv6(v6) => {
            out.push(TUN_ATYP_IPV6);
            out.push(16);
            out.extend_from_slice(&v6.octets());
        }
        TargetAddr::Domain(dom) => {
            let bytes = dom.as_bytes();
            if bytes.is_empty() || bytes.len() > 253 {
                return Err(ProtoError::InvalidTarget("invalid domain length".into()));
            }
            out.push(TUN_ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&req.target.port.to_be_bytes());
    out.push(req.flags);
    debug_assert!(out.len() <= MAX_TUN_HEADER_BYTES);
    Ok(out)
}

/// Try to decode a `TunOpenRequest` from the start of `buf`.
/// Returns `Ok(None)` when incomplete, or `Ok(Some((req, consumed_len)))`.
pub fn try_decode_tun_open(
    buf: &[u8],
    allow_loopback: bool,
) -> Result<Option<(TunOpenRequest, usize)>, ProtoError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let ver = buf[0];
    let cmd = buf[1];
    let atyp = buf[2];
    let addr_len = buf[3] as usize;
    if ver != TUN_HEADER_VERSION {
        return Err(ProtoError::InvalidInput(format!(
            "unsupported tunnel header version 0x{ver:02x}"
        )));
    }
    if cmd != TUN_CMD_TCP_CONNECT {
        return Err(ProtoError::InvalidInput(format!(
            "unsupported tunnel command 0x{cmd:02x}"
        )));
    }
    let expected_addr_len = match atyp {
        TUN_ATYP_IPV4 => {
            if addr_len != 4 {
                return Err(ProtoError::InvalidInput("IPv4 addr_len must be 4".into()));
            }
            4
        }
        TUN_ATYP_IPV6 => {
            if addr_len != 16 {
                return Err(ProtoError::InvalidInput("IPv6 addr_len must be 16".into()));
            }
            16
        }
        TUN_ATYP_DOMAIN => {
            if addr_len == 0 || addr_len > 253 {
                return Err(ProtoError::InvalidInput("domain addr_len out of range".into()));
            }
            addr_len
        }
        other => {
            return Err(ProtoError::InvalidInput(format!(
                "unsupported address type 0x{other:02x}"
            )));
        }
    };
    let total = 4 + expected_addr_len + 2 + 1;
    if total > MAX_TUN_HEADER_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: total,
            max: MAX_TUN_HEADER_BYTES,
        });
    }
    if buf.len() < total {
        return Ok(None);
    }
    let addr_slice = &buf[4..4 + expected_addr_len];
    let port = u16::from_be_bytes([buf[4 + expected_addr_len], buf[5 + expected_addr_len]]);
    let flags = buf[6 + expected_addr_len];
    let host_str = match atyp {
        TUN_ATYP_IPV4 => Ipv4Addr::new(addr_slice[0], addr_slice[1], addr_slice[2], addr_slice[3])
            .to_string(),
        TUN_ATYP_IPV6 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(addr_slice);
            Ipv6Addr::from(arr).to_string()
        }
        TUN_ATYP_DOMAIN => std::str::from_utf8(addr_slice)
            .map_err(|_| ProtoError::InvalidTarget("non-UTF8 domain in tunnel header".into()))?
            .to_string(),
        _ => unreachable!(),
    };
    let target = validate_target_with_opts(&host_str, port, allow_loopback)?;
    Ok(Some((TunOpenRequest { target, flags }, total)))
}

/// Encode 2-byte Data Tunnel open reply `[ver=0x01][status]`.
#[inline]
pub const fn encode_tun_reply(status: u8) -> [u8; 2] {
    [TUN_HEADER_VERSION, status]
}

/// Decode 2-byte Data Tunnel open reply.
pub fn decode_tun_reply(bytes: [u8; 2]) -> Result<u8, ProtoError> {
    if bytes[0] != TUN_HEADER_VERSION {
        return Err(ProtoError::InvalidInput(format!(
            "unexpected tunnel reply version 0x{:02x}",
            bytes[0]
        )));
    }
    Ok(bytes[1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssrf::validate_target;

    #[test]
    fn control_frames_roundtrip_and_enforce_bounds() {
        let msgs = [
            ControlMessage::ClientHello(ClientHello {
                protocol: 1,
                session_id: "0123456789abcdef0123456789abcdef".into(),
                client_version: "0.7.0".into(),
                max_streams: 256,
            }),
            ControlMessage::ServerHello(ServerHello {
                protocol: 1,
                server_version: "0.7.0".into(),
                node_id: "tokyo-01".into(),
                egress_ip: Some("198.51.100.10".into()),
                egress_country: Some("JP".into()),
                egress_asn: None,
                egress_city: Some("Tokyo".into()),
                egress_isp: Some("Example ISP".into()),
                max_streams: 256,
                heartbeat_interval_ms: 5000,
            }),
            ControlMessage::Ping(ControlPing {
                seq: 7,
                client_mono_ns: 999999,
            }),
            ControlMessage::Pong(ControlPong {
                seq: 7,
                egress_ok: true,
                egress_ip: Some("198.51.100.10".into()),
                egress_country: Some("JP".into()),
                egress_city: Some("Tokyo".into()),
                egress_isp: Some("Example ISP".into()),
                active_streams: 3,
            }),
            ControlMessage::RevokeSession(RevokeSession {
                reason: "manual_block".into(),
            }),
            ControlMessage::ServerNotice(ServerNotice {
                code: "EGRESS_CHANGED".into(),
                detail: "new ip".into(),
                egress_ip: Some("198.51.100.11".into()),
            }),
        ];

        let mut stream_buf = Vec::new();
        for m in &msgs {
            stream_buf.extend_from_slice(&encode_control_frame(m).unwrap());
        }
        for expected in &msgs {
            let decoded = try_pop_control_frame(&mut stream_buf).unwrap().unwrap();
            assert_eq!(&decoded, expected);
        }
        assert!(stream_buf.is_empty());

        // Oversized length rejected immediately without allocating payload.
        let mut bad = ((MAX_CTRL_FRAME_BYTES as u32) + 1).to_be_bytes().to_vec();
        assert!(matches!(
            try_pop_control_frame(&mut bad),
            Err(ProtoError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn tun_open_header_roundtrip_with_pipelined_data() {
        let req = TunOpenRequest {
            target: validate_target("api.anthropic.com", 443).unwrap(),
            flags: 0x01,
        };
        let mut wire = encode_tun_open(&req).unwrap();
        let hdr_len = wire.len();
        wire.extend_from_slice(b"HELLO_PIPELINED");

        let (decoded, consumed) = try_decode_tun_open(&wire, false).unwrap().unwrap();
        assert_eq!(decoded, req);
        assert_eq!(consumed, hdr_len);
        assert_eq!(&wire[consumed..], b"HELLO_PIPELINED");
    }

    #[test]
    fn rejects_zero_heartbeat_zero_max_streams_bad_session_id_and_zero_port() {
        // ServerHello with heartbeat_interval_ms == 0 MUST be rejected.
        let bad_hb = ControlMessage::ServerHello(ServerHello {
            protocol: CM_PROTOCOL_VERSION,
            server_version: "0.7.0".into(),
            node_id: "n1".into(),
            egress_ip: None,
            egress_country: None,
            egress_asn: None,
            egress_city: None,
            egress_isp: None,
            max_streams: 64,
            heartbeat_interval_ms: 0,
        });
        let mut buf = encode_control_frame(&bad_hb).unwrap();
        assert!(try_pop_control_frame(&mut buf).is_err());

        // ServerHello with max_streams == 0 MUST be rejected.
        let bad_srv_streams = ControlMessage::ServerHello(ServerHello {
            protocol: CM_PROTOCOL_VERSION,
            server_version: "0.7.0".into(),
            node_id: "n1".into(),
            egress_ip: None,
            egress_country: None,
            egress_asn: None,
            egress_city: None,
            egress_isp: None,
            max_streams: 0,
            heartbeat_interval_ms: 5000,
        });
        let mut buf = encode_control_frame(&bad_srv_streams).unwrap();
        assert!(try_pop_control_frame(&mut buf).is_err());

        // ClientHello with max_streams == 0 MUST be rejected.
        let bad_cli_streams = ControlMessage::ClientHello(ClientHello {
            protocol: CM_PROTOCOL_VERSION,
            session_id: "0123456789abcdef".into(),
            client_version: "0.7.0".into(),
            max_streams: 0,
        });
        let mut buf = encode_control_frame(&bad_cli_streams).unwrap();
        assert!(try_pop_control_frame(&mut buf).is_err());

        // ClientHello with non-printable / whitespace / ANSI / UTF-8 session_id MUST be rejected.
        for bad_sid in ["abc def", "abc\ndef", "abc\rdef", "abc\x1b[31m", "abc\0def", "会话id"] {
            let bad_cli = ControlMessage::ClientHello(ClientHello {
                protocol: CM_PROTOCOL_VERSION,
                session_id: bad_sid.into(),
                client_version: "0.7.0".into(),
                max_streams: 16,
            });
            let mut buf = encode_control_frame(&bad_cli).unwrap();
            assert!(
                try_pop_control_frame(&mut buf).is_err(),
                "expected session_id rejected: {bad_sid:?}"
            );
        }

        // encode_tun_open with port == 0 MUST be rejected.
        let bad_req = TunOpenRequest {
            target: ValidatedTarget {
                addr: TargetAddr::Domain("api.anthropic.com".into()),
                port: 0,
            },
            flags: 0,
        };
        assert!(encode_tun_open(&bad_req).is_err());
    }

    #[test]
    fn wire_backward_compatibility_for_egress_city_and_isp() {
        // Legacy 0.7.0 ServerHello JSON without egress_city/egress_isp decodes cleanly.
        let legacy_hello = br#"{"protocol":1,"server_version":"0.7.0","node_id":"n1","egress_ip":"198.51.100.1","egress_country":"US","max_streams":128,"heartbeat_interval_ms":5000}"#;
        let decoded = decode_control_body(TAG_SERVER_HELLO, legacy_hello).unwrap();
        match decoded {
            ControlMessage::ServerHello(sh) => {
                assert_eq!(sh.egress_city, None);
                assert_eq!(sh.egress_isp, None);
                assert_eq!(sh.egress_country.as_deref(), Some("US"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Legacy 0.7.0 ControlPong JSON without egress_city/egress_isp decodes cleanly.
        let legacy_pong = br#"{"seq":42,"egress_ok":true,"egress_ip":"198.51.100.1","egress_country":"US","active_streams":2}"#;
        let decoded_pong = decode_control_body(TAG_PONG, legacy_pong).unwrap();
        match decoded_pong {
            ControlMessage::Pong(p) => {
                assert_eq!(p.seq, 42);
                assert_eq!(p.egress_city, None);
                assert_eq!(p.egress_isp, None);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // None values are omitted on serialization so older clients with deny_unknown_fields remain compatible.
        let minimal_hello = ServerHello {
            protocol: 1,
            server_version: "0.8.0".into(),
            node_id: "n2".into(),
            egress_ip: None,
            egress_country: None,
            egress_asn: None,
            egress_city: None,
            egress_isp: None,
            max_streams: 64,
            heartbeat_interval_ms: 5000,
        };
        let encoded = serde_json::to_string(&minimal_hello).unwrap();
        assert!(!encoded.contains("egress_city"));
        assert!(!encoded.contains("egress_isp"));
    }
}
