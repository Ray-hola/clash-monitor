//! Pure-Rust VLESS gRPC ("Gun" / `POST /{service_name}/Tun`) transport over HTTP/2.
//!
//! Works over any `AsyncRead + AsyncWrite + Unpin + Send + 'static` stream —
//! including standard `rustls` TLS (`ALPN: h2`) and [`crate::reality::RealityTlsStream`].
//!
//! Wire framing:
//! - HTTP/2 `POST /{service_name}/Tun` with `content-type: application/grpc`,
//!   `te: trailers`, `user-agent: grpc-go/1.64.0`.
//! - Outgoing & incoming messages are standard uncompressed gRPC length-prefixed
//!   frames (`[0x00, msg_len: u32 BE, protobuf]`) carrying protobuf
//!   `message Hunk { bytes data = 1; }`.
//! - Fails closed on compressed frames (`flags != 0`) or oversized messages
//!   (> 256 KiB).

#![forbid(unsafe_code)]

use crate::outbound::OutboundError;
use bytes::{Bytes, BytesMut};
use http::{HeaderValue, Method, Request, Uri};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// Maximum plaintext bytes written into a single protobuf Hunk / gRPC frame (16 KiB).
const GRPC_MAX_WRITE_CHUNK: usize = 16 * 1024;

/// Maximum single incoming gRPC frame payload length accepted (256 KiB).
const GRPC_MAX_READ_FRAME_BYTES: usize = 256 * 1024;

/// Validate a gRPC `serviceName` (1..=128 printable ASCII chars, no whitespace,
/// no control chars, no `..`, `?`, `#`, or `\`).
pub fn is_valid_grpc_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'?' | b'#' | b'\\'))
}

fn encode_varint(mut value: usize, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn decode_varint(input: &[u8]) -> Result<(u64, usize), &'static str> {
    let mut val: u64 = 0;
    let mut shift = 0u32;
    for (idx, &b) in input.iter().enumerate() {
        if shift >= 64 || (shift == 63 && b > 1) {
            return Err("protobuf varint overflow");
        }
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, idx + 1));
        }
        shift += 7;
    }
    Err("truncated protobuf varint")
}

/// Encode a payload chunk as a gRPC length-prefixed `Hunk { bytes data = 1; }` frame.
pub(crate) fn encode_grpc_hunk(payload: &[u8]) -> Bytes {
    let mut pb_len_buf = Vec::with_capacity(5);
    encode_varint(payload.len(), &mut pb_len_buf);
    let msg_len = 1 + pb_len_buf.len() + payload.len();
    let mut out = Vec::with_capacity(5 + msg_len);
    out.push(0x00); // uncompressed gRPC frame
    out.extend_from_slice(&(msg_len as u32).to_be_bytes());
    out.push(0x0a); // field 1, wire type 2 (length-delimited)
    out.extend_from_slice(&pb_len_buf);
    out.extend_from_slice(payload);
    Bytes::from(out)
}

/// Decode protobuf `Hunk { bytes data = 1; }`, skipping unknown fields safely.
pub(crate) fn decode_protobuf_hunk(msg: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < msg.len() {
        let (tag, tag_len) = decode_varint(&msg[pos..])?;
        pos += tag_len;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                // varint
                let (_, vlen) = decode_varint(&msg[pos..])?;
                pos += vlen;
            }
            1 => {
                // 64-bit
                pos = pos.checked_add(8).ok_or("protobuf 64-bit overflow")?;
                if pos > msg.len() {
                    return Err("truncated protobuf 64-bit field");
                }
            }
            2 => {
                // length-delimited
                let (len_u64, llen) = decode_varint(&msg[pos..])?;
                pos += llen;
                let len = usize::try_from(len_u64).map_err(|_| "protobuf length overflow")?;
                let end = pos.checked_add(len).ok_or("protobuf slice overflow")?;
                if end > msg.len() {
                    return Err("truncated protobuf length-delimited field");
                }
                if field_num == 1 {
                    out.extend_from_slice(&msg[pos..end]);
                }
                pos = end;
            }
            5 => {
                // 32-bit
                pos = pos.checked_add(4).ok_or("protobuf 32-bit overflow")?;
                if pos > msg.len() {
                    return Err("truncated protobuf 32-bit field");
                }
            }
            _ => return Err("unsupported protobuf wire type in gRPC Hunk"),
        }
    }
    Ok(out)
}

/// Bidirectional stream implementing VLESS/Trojan gRPC Gun framing over HTTP/2.
pub struct GrpcGunStream {
    send: h2::SendStream<Bytes>,
    resp_fut: Option<h2::client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    conn_task: JoinHandle<()>,
    raw_in: BytesMut,
    plain_in: BytesMut,
    pending_out: Option<Bytes>,
    eof: bool,
    shutting_down: bool,
}

impl Drop for GrpcGunStream {
    fn drop(&mut self) {
        self.conn_task.abort();
    }
}

/// Perform an HTTP/2 gRPC Gun handshake (`POST /{service_name}/Tun`) over `stream`.
pub async fn grpc_gun_handshake<S>(
    stream: S,
    authority: &str,
    service_name: &str,
    deadline: Instant,
) -> Result<GrpcGunStream, OutboundError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_name.trim_matches('/');
    if !is_valid_grpc_service_name(svc) {
        return Err(OutboundError::InvalidConfig(
            "invalid gRPC serviceName".into(),
        ));
    }
    let clean_auth = authority.trim();
    if clean_auth.is_empty()
        || !clean_auth.is_ascii()
        || clean_auth.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(OutboundError::InvalidConfig("invalid gRPC authority".into()));
    }

    let rem = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_millis(1));

    let (mut client, connection) = tokio::time::timeout(
        rem,
        h2::client::Builder::new()
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .enable_push(false)
            .handshake(stream),
    )
    .await
    .map_err(|_| OutboundError::Timeout("gRPC HTTP/2 handshake timed out".into()))?
    .map_err(|e| OutboundError::ProtocolError(format!("gRPC HTTP/2 handshake failed: {e}")))?;

    let conn_task = tokio::spawn(async move {
        let _ = connection.await;
    });

    let path = format!("/{svc}/Tun");
    let uri = Uri::builder()
        .scheme("https")
        .authority(clean_auth)
        .path_and_query(path.as_str())
        .build()
        .map_err(|e| {
            conn_task.abort();
            OutboundError::InvalidConfig(format!("invalid gRPC URI: {e}"))
        })?;

    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        )
        .header(http::header::TE, HeaderValue::from_static("trailers"))
        .header(
            http::header::USER_AGENT,
            HeaderValue::from_static("grpc-go/1.64.0"),
        )
        .body(())
        .map_err(|e| {
            conn_task.abort();
            OutboundError::ProtocolError(format!("failed to build gRPC request: {e}"))
        })?;

    let (resp_fut, send) = client.send_request(req, false).map_err(|e| {
        conn_task.abort();
        OutboundError::ProtocolError(format!("failed to open gRPC stream: {e}"))
    })?;

    // Resolve `resp_fut` lazily on the first `poll_read`: grpc-go servers (e.g.
    // Xray) wait for the client's first DATA frame before sending HTTP/2 200 OK
    // response headers.
    let _ = deadline;
    Ok(GrpcGunStream {
        send,
        resp_fut: Some(resp_fut),
        recv: None,
        conn_task,
        raw_in: BytesMut::with_capacity(8192),
        plain_in: BytesMut::with_capacity(8192),
        pending_out: None,
        eof: false,
        shutting_down: false,
    })
}

impl GrpcGunStream {
    pub(crate) fn abort_connection(&self) {
        self.conn_task.abort();
    }

    fn drain_frames(&mut self) -> io::Result<()> {
        while self.raw_in.len() >= 5 {
            let compressed = self.raw_in[0];
            if compressed != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "compressed gRPC frames are unsupported",
                ));
            }
            let msg_len = u32::from_be_bytes([
                self.raw_in[1],
                self.raw_in[2],
                self.raw_in[3],
                self.raw_in[4],
            ]) as usize;
            if msg_len > GRPC_MAX_READ_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "gRPC frame exceeds maximum allowed size",
                ));
            }
            let total = 5 + msg_len;
            if self.raw_in.len() < total {
                break;
            }
            let msg = self.raw_in.split_to(total);
            let payload = decode_protobuf_hunk(&msg[5..])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if !payload.is_empty() {
                self.plain_in.extend_from_slice(&payload);
            }
        }
        Ok(())
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(mut frame) = self.pending_out.take() {
            let needed = frame.len();
            if self.send.capacity() == 0 {
                self.send.reserve_capacity(needed);
            }
            match self.send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(cap))) => {
                    let send_len = cap.min(needed);
                    if send_len == 0 {
                        self.pending_out = Some(frame);
                        return Poll::Pending;
                    }
                    let chunk = frame.split_to(send_len);
                    self.send
                        .send_data(chunk, false)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
                    if !frame.is_empty() {
                        self.pending_out = Some(frame);
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC send stream closed",
                    )));
                }
                Poll::Pending => {
                    self.pending_out = Some(frame);
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for GrpcGunStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.plain_in.is_empty() {
                let n = buf.remaining().min(this.plain_in.len());
                buf.put_slice(&this.plain_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.recv.is_none() {
                let Some(ref mut fut) = this.resp_fut else {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                };
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        this.resp_fut = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            format!("gRPC response failed: {e}"),
                        )));
                    }
                    Poll::Ready(Ok(resp)) => {
                        this.resp_fut = None;
                        if resp.status() != http::StatusCode::OK {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("gRPC server rejected /Tun stream with HTTP {}", resp.status()),
                            )));
                        }
                        if let Some(grpc_status) = resp
                            .headers()
                            .get("grpc-status")
                            .and_then(|v| v.to_str().ok())
                        {
                            if grpc_status != "0" {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    format!("gRPC server returned non-zero grpc-status={grpc_status}"),
                                )));
                            }
                        }
                        this.recv = Some(resp.into_body());
                    }
                }
            }
            let recv = this.recv.as_mut().expect("recv initialized");
            match recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len > 0 {
                        let _ = recv.flow_control().release_capacity(len);
                        this.raw_in.extend_from_slice(&chunk);
                        this.drain_frames()?;
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)));
                }
                Poll::Ready(None) => {
                    this.eof = true;
                    if !this.raw_in.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated gRPC frame at end of stream",
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for GrpcGunStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutting_down {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC stream is shutting down",
            )));
        }
        if this.pending_out.is_some() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(GRPC_MAX_WRITE_CHUNK);
        let frame = encode_grpc_hunk(&buf[..n]);
        this.pending_out = Some(frame);
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_pending(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.shutting_down = true;
        if this.pending_out.is_some() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let _ = this.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

/// Raw HTTP/2 (`network: h2` / `type=http`) bidirectional stream (`PUT {path}`).
pub struct H2Stream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    conn_task: JoinHandle<()>,
    plain_in: BytesMut,
    pending_out: Option<Bytes>,
    eof: bool,
    shutting_down: bool,
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        self.conn_task.abort();
    }
}

impl H2Stream {
    pub(crate) fn abort_connection(&self) {
        self.conn_task.abort();
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(mut frame) = self.pending_out.take() {
            let needed = frame.len();
            if self.send.capacity() == 0 {
                self.send.reserve_capacity(needed);
            }
            match self.send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(cap))) => {
                    let send_len = cap.min(needed);
                    if send_len == 0 {
                        self.pending_out = Some(frame);
                        return Poll::Pending;
                    }
                    let chunk = frame.split_to(send_len);
                    self.send
                        .send_data(chunk, false)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
                    if !frame.is_empty() {
                        self.pending_out = Some(frame);
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "H2 send stream closed",
                    )));
                }
                Poll::Pending => {
                    self.pending_out = Some(frame);
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Perform an HTTP/2 transport handshake (`PUT {path}`) over `stream` (TLS or REALITY).
pub async fn h2_transport_handshake<S>(
    stream: S,
    authority: &str,
    path: &str,
    deadline: Instant,
) -> Result<H2Stream, OutboundError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let clean_path = if path.is_empty() { "/" } else { path };
    if !clean_path.starts_with('/')
        || clean_path.len() > 256
        || clean_path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(OutboundError::InvalidConfig(
            "invalid HTTP/2 transport path".into(),
        ));
    }
    let clean_auth = authority.trim();
    if clean_auth.is_empty()
        || !clean_auth.is_ascii()
        || clean_auth.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(OutboundError::InvalidConfig(
            "invalid HTTP/2 authority".into(),
        ));
    }

    let rem = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_millis(1));
    let (mut client, connection) = tokio::time::timeout(
        rem,
        h2::client::Builder::new()
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .enable_push(false)
            .handshake(stream),
    )
    .await
    .map_err(|_| OutboundError::Timeout("HTTP/2 transport handshake timed out".into()))?
    .map_err(|e| OutboundError::ProtocolError(format!("HTTP/2 transport handshake failed: {e}")))?;

    let conn_task = tokio::spawn(async move {
        let _ = connection.await;
    });

    let uri = Uri::builder()
        .scheme("https")
        .authority(clean_auth)
        .path_and_query(clean_path)
        .build()
        .map_err(|e| {
            conn_task.abort();
            OutboundError::InvalidConfig(format!("invalid H2 URI: {e}"))
        })?;

    let req = Request::builder()
        .method(Method::PUT)
        .uri(uri)
        .header(
            http::header::USER_AGENT,
            HeaderValue::from_static(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            ),
        )
        .body(())
        .map_err(|e| {
            conn_task.abort();
            OutboundError::ProtocolError(format!("failed to build H2 request: {e}"))
        })?;

    let (resp_fut, send) = client.send_request(req, false).map_err(|e| {
        conn_task.abort();
        OutboundError::ProtocolError(format!("failed to open H2 stream: {e}"))
    })?;

    let rem = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_millis(1));
    let resp = tokio::time::timeout(rem, resp_fut)
        .await
        .map_err(|_| {
            conn_task.abort();
            OutboundError::Timeout("H2 response headers timed out".into())
        })?
        .map_err(|e| {
            conn_task.abort();
            OutboundError::ProtocolError(format!("H2 response failed: {e}"))
        })?;

    if resp.status() != http::StatusCode::OK {
        let status = resp.status();
        conn_task.abort();
        return Err(OutboundError::ProtocolError(format!(
            "H2 server rejected PUT stream with HTTP {status}"
        )));
    }

    Ok(H2Stream {
        send,
        recv: resp.into_body(),
        conn_task,
        plain_in: BytesMut::with_capacity(8192),
        pending_out: None,
        eof: false,
        shutting_down: false,
    })
}

impl AsyncRead for H2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.plain_in.is_empty() {
                let n = buf.remaining().min(this.plain_in.len());
                buf.put_slice(&this.plain_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len > 0 {
                        let _ = this.recv.flow_control().release_capacity(len);
                        this.plain_in.extend_from_slice(&chunk);
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)));
                }
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutting_down {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H2 stream is shutting down",
            )));
        }
        if this.pending_out.is_some() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(GRPC_MAX_WRITE_CHUNK);
        this.pending_out = Some(Bytes::copy_from_slice(&buf[..n]));
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_pending(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.shutting_down = true;
        if this.pending_out.is_some() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let _ = this.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn service_name_validation_and_hunk_roundtrip() {
        assert!(is_valid_grpc_service_name("GunService"));
        assert!(is_valid_grpc_service_name("pkg.v1.Tunnel/extra"));
        assert!(!is_valid_grpc_service_name(""));
        assert!(!is_valid_grpc_service_name("../evil"));
        assert!(!is_valid_grpc_service_name("a?b=c"));
        assert!(!is_valid_grpc_service_name("has space"));

        let samples = [&b""[..], &b"hello"[..], &vec![0xab; 16384][..]];
        for s in samples {
            let frame = encode_grpc_hunk(s);
            assert_eq!(frame[0], 0);
            let msg_len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
            assert_eq!(frame.len(), 5 + msg_len);
            let decoded = decode_protobuf_hunk(&frame[5..]).expect("decode hunk");
            assert_eq!(decoded.as_slice(), s);
        }
    }

    #[test]
    fn rejects_compressed_and_oversized_grpc_frames() {
        let (client_io, _server_io) = tokio::io::duplex(1024);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let h2_server = tokio::spawn(async move {
                let mut conn = h2::server::handshake(_server_io).await.unwrap();
                let (req, mut respond) = conn.accept().await.unwrap().unwrap();
                assert_eq!(req.uri().path(), "/GunService/Tun");
                let resp = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                // Send compressed frame (flags = 1)
                send.send_data(Bytes::from_static(&[1, 0, 0, 0, 2, 0x0a, 0x00]), false)
                    .unwrap();
                let _ = conn.accept().await;
            });

            let mut gs = grpc_gun_handshake(
                client_io,
                "example.com",
                "GunService",
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .expect("handshake");

            let mut buf = [0u8; 16];
            let err = gs.read(&mut buf).await.unwrap_err();
            assert!(err.to_string().contains("compressed"));
            h2_server.abort();
        });
    }

    #[tokio::test]
    async fn loopback_h2_gun_echo_roundtrip() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server_io).await.unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    tokio::spawn(async move {
                        assert_eq!(req.method(), Method::POST);
                        assert_eq!(req.uri().path(), "/custom.svc/Tun");
                        assert_eq!(
                            req.headers().get("content-type").unwrap(),
                            "application/grpc"
                        );
                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        let mut recv = req.into_body();
                        while let Some(Ok(chunk)) = recv.data().await {
                            let len = chunk.len();
                            let _ = recv.flow_control().release_capacity(len);
                            if send.send_data(chunk, false).is_err() {
                                break;
                            }
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    });
                }
            });

            let mut gs = grpc_gun_handshake(
                client_io,
                "cdn.example.com",
                "custom.svc",
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .expect("grpc handshake");

            let payload = b"hello vless grpc gun world!".repeat(1000);
            gs.write_all(&payload).await.expect("write");
            gs.flush().await.expect("flush");
            let mut echoed = vec![0u8; payload.len()];
            gs.read_exact(&mut echoed).await.expect("read_exact");
            assert_eq!(echoed, payload);
            gs.shutdown().await.expect("shutdown");
            drop(gs);
            let _ = srv.await;
        })
        .await
        .expect("loopback_h2_gun_echo_roundtrip timed out");
    }

    #[tokio::test]
    async fn loopback_h2_put_transport_echo_roundtrip() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server_io).await.unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    tokio::spawn(async move {
                        assert_eq!(req.method(), Method::PUT);
                        assert_eq!(req.uri().path(), "/h2tunnel");
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        let mut recv = req.into_body();
                        while let Some(Ok(chunk)) = recv.data().await {
                            let len = chunk.len();
                            let _ = recv.flow_control().release_capacity(len);
                            if send.send_data(chunk, false).is_err() {
                                break;
                            }
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    });
                }
            });

            let mut h2s = h2_transport_handshake(
                client_io,
                "h2.example.com",
                "/h2tunnel",
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .expect("h2 handshake");

            let payload = b"raw http2 transport payload!".repeat(800);
            h2s.write_all(&payload).await.expect("write");
            h2s.flush().await.expect("flush");
            let mut got = vec![0u8; payload.len()];
            h2s.read_exact(&mut got).await.expect("read_exact");
            assert_eq!(got, payload);
            h2s.shutdown().await.expect("shutdown");
            drop(h2s);
            let _ = srv.await;
        })
        .await
        .expect("loopback_h2_put_transport_echo_roundtrip timed out");
    }
}
