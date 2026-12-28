//! Minimal HTTP/1.1 client: one POST per connection, streamed response body, no redirects.
//!
//! Dropping the response closes the socket, which is how cancellation and stall aborts reach the
//! provider.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::uri::{Scheme, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use super::types::ProviderError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const READ_CHUNK: usize = 16 * 1024;

/// Validated provider base URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Endpoint {
    host: String,
    port: u16,
    authority: String,
    base_path: String,
}

impl Endpoint {
    /// Accepts `http://` URLs on loopback only: this build carries no TLS connector, and a
    /// credential must never cross a network in the clear.
    pub(super) fn parse(base_url: &str) -> Result<Self, ProviderError> {
        let uri: Uri = base_url
            .trim()
            .parse()
            .map_err(|_| ProviderError::InvalidConfig("provider base URL is not a valid URL"))?;
        if uri.scheme() == Some(&Scheme::HTTPS) {
            return Err(ProviderError::InvalidConfig(
                "https endpoints need a TLS connector this build does not include; use a loopback proxy",
            ));
        }
        if uri.scheme() != Some(&Scheme::HTTP) {
            return Err(ProviderError::InvalidConfig(
                "provider base URL must start with http://",
            ));
        }
        let Some(authority) = uri.authority() else {
            return Err(ProviderError::InvalidConfig(
                "provider base URL has no host",
            ));
        };
        if authority.as_str().contains('@') {
            return Err(ProviderError::InvalidConfig(
                "provider base URL must not contain credentials",
            ));
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !loopback {
            return Err(ProviderError::InvalidConfig(
                "plaintext provider endpoints are limited to loopback",
            ));
        }
        Ok(Self {
            host,
            port: authority.port_u16().unwrap_or(80),
            authority: authority.as_str().to_owned(),
            base_path: uri.path().trim_end_matches('/').to_owned(),
        })
    }

    /// Request target for `path`, tolerating a base URL that already ends in its version segment.
    fn target(&self, path: &str) -> String {
        let version_end = path[1..].find('/').map_or(path.len(), |at| at + 1);
        let base = self
            .base_path
            .strip_suffix(&path[..version_end])
            .unwrap_or(&self.base_path);
        format!("{base}{path}")
    }
}

/// Response head plus its unread body.
#[derive(Debug)]
pub(super) struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Body,
}

impl Response {
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }
}

/// Sends one JSON POST and returns once the response head arrives.
pub(super) async fn post(
    endpoint: &Endpoint,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ProviderError> {
    let connect = TcpStream::connect((endpoint.host.as_str(), endpoint.port));
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| ProviderError::Connect(io::ErrorKind::TimedOut.into()))?
        .map_err(ProviderError::Connect)?;
    let (mut reader, mut writer) = stream.into_split();

    let mut request = format!(
        "POST {} HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\naccept-encoding: identity\r\nconnection: close\r\n",
        endpoint.target(path),
        endpoint.authority,
        body.len()
    )
    .into_bytes();
    for (name, value) in headers {
        request.extend_from_slice(name.as_str().as_bytes());
        request.extend_from_slice(b": ");
        request.extend_from_slice(value.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");

    // A server may answer (413, 429) and stop reading while the body is still being sent, so the
    // head is awaited alongside the write and wins over a write error.
    let head = {
        let write = async {
            writer.write_all(&request).await?;
            writer.write_all(body).await?;
            writer.flush().await
        };
        let read = read_head(&mut reader);
        tokio::pin!(write, read);
        let mut written = false;
        loop {
            tokio::select! {
                head = &mut read => break head,
                _ = &mut write, if !written => written = true,
            }
        }
    }
    .map_err(ProviderError::Connect)?;

    let framing = Framing::from_head(head.status, &head.headers);
    Ok(Response {
        status: head.status,
        headers: head.headers,
        body: Body {
            reader,
            _writer: writer,
            buf: head.rest,
            framing,
        },
    })
}

struct Head {
    status: u16,
    headers: HeaderMap,
    rest: Vec<u8>,
}

async fn read_head(reader: &mut OwnedReadHalf) -> io::Result<Head> {
    let mut buf = Vec::with_capacity(READ_CHUNK);
    loop {
        if let Some((consumed, status, headers)) = parse_head(&buf)? {
            let rest = buf.split_off(consumed);
            // 1xx responses precede the real one.
            if (100..200).contains(&status) {
                buf = rest;
                continue;
            }
            return Ok(Head {
                status,
                headers,
                rest,
            });
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(invalid_data("response head too large"));
        }
        if reader.read_buf(&mut buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

fn parse_head(buf: &[u8]) -> io::Result<Option<(usize, u16, HeaderMap)>> {
    let mut slots = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Response::new(&mut slots);
    let consumed = match parsed.parse(buf) {
        Ok(httparse::Status::Complete(consumed)) => consumed,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err(invalid_data("malformed response head")),
    };
    let mut headers = HeaderMap::new();
    for header in parsed.headers.iter() {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(header.name.as_bytes()),
            HeaderValue::from_bytes(header.value),
        ) {
            headers.append(name, value);
        }
    }
    Ok(Some((consumed, parsed.code.unwrap_or_default(), headers)))
}

fn invalid_data(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    UntilClose,
    Done,
}

impl Framing {
    fn from_head(status: u16, headers: &HeaderMap) -> Self {
        if matches!(status, 204 | 304) {
            return Self::Done;
        }
        let chunked = headers
            .get_all(http::header::TRANSFER_ENCODING)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| value.to_ascii_lowercase().contains("chunked"));
        if chunked {
            return Self::ChunkSize;
        }
        headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()?.trim().parse().ok())
            .map_or(Self::UntilClose, Self::Length)
    }
}

/// Response body, read piece by piece.
#[derive(Debug)]
pub(super) struct Body {
    reader: OwnedReadHalf,
    // Dropping the write half would half-close the socket, which some servers read as an abort.
    _writer: OwnedWriteHalf,
    buf: Vec<u8>,
    framing: Framing,
}

impl Body {
    /// Next non-empty piece, or `None` once the body ended as its framing promised.
    pub(super) async fn chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(piece) = self.take_buffered()? {
                return Ok(Some(piece));
            }
            if self.framing == Framing::Done {
                return Ok(None);
            }
            self.buf.reserve(READ_CHUNK);
            if self.reader.read_buf(&mut self.buf).await? == 0 {
                if self.framing == Framing::UntilClose {
                    self.framing = Framing::Done;
                    return Ok(None);
                }
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// Collects the body up to `limit` bytes, keeping what arrived if the connection breaks.
    pub(super) async fn collect(&mut self, limit: usize) -> Vec<u8> {
        let mut all = Vec::new();
        while all.len() < limit {
            match self.chunk().await {
                Ok(Some(piece)) => all.extend_from_slice(&piece),
                Ok(None) | Err(_) => break,
            }
        }
        all.truncate(limit);
        all
    }

    fn take_buffered(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.framing {
                Framing::Done => return Ok(None),
                Framing::Length(0) => self.framing = Framing::Done,
                Framing::UntilClose => {
                    return Ok((!self.buf.is_empty()).then(|| std::mem::take(&mut self.buf)));
                }
                Framing::Length(left) => {
                    return Ok(self.take_up_to(left).map(|(piece, left)| {
                        self.framing = Framing::Length(left);
                        piece
                    }));
                }
                Framing::ChunkData(left) => {
                    return Ok(self.take_up_to(left).map(|(piece, left)| {
                        self.framing = if left == 0 {
                            Framing::ChunkEnd
                        } else {
                            Framing::ChunkData(left)
                        };
                        piece
                    }));
                }
                Framing::ChunkEnd => {
                    if self.buf.len() < 2 {
                        return Ok(None);
                    }
                    if !self.buf.starts_with(b"\r\n") {
                        return Err(invalid_data("malformed chunk"));
                    }
                    self.buf.drain(..2);
                    self.framing = Framing::ChunkSize;
                }
                Framing::ChunkSize => match httparse::parse_chunk_size(&self.buf) {
                    Ok(httparse::Status::Complete((consumed, size))) => {
                        self.buf.drain(..consumed);
                        // Trailers carry nothing used here and the connection closes after them.
                        self.framing = if size == 0 {
                            Framing::Done
                        } else {
                            Framing::ChunkData(size)
                        };
                    }
                    Ok(httparse::Status::Partial) => return Ok(None),
                    Err(_) => return Err(invalid_data("malformed chunk size")),
                },
            }
        }
    }

    fn take_up_to(&mut self, left: u64) -> Option<(Vec<u8>, u64)> {
        if self.buf.is_empty() {
            return None;
        }
        let take = usize::try_from(left).map_or(self.buf.len(), |left| left.min(self.buf.len()));
        let rest = self.buf.split_off(take);
        let piece = std::mem::replace(&mut self.buf, rest);
        Some((piece, left.saturating_sub(take as u64)))
    }
}
