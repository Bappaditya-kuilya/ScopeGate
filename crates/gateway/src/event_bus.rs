//! Opt-in Redis pub/sub fan-out for gateway SSE events (observability only).
//!
//! When `GATEWAY_REDIS_URL` is set, each emitted event is also published to
//! Redis and each process forwards events published by *other* processes into
//! its local SSE broadcast channel. This changes nothing about enforcement:
//! Redis failures degrade to local-only events and never block `emit_event`.
//!
//! Hand-rolled minimal RESP client (no streams/consumer groups, no new crate
//! dependency): commands are encoded as RESP bulk strings, inbound frames are
//! parsed from a byte buffer so split/coalesced reads are handled.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, Mutex};

pub const CHANNEL: &str = "scopegate.events";
const BACKOFF: Duration = Duration::from_secs(1);
const MAX_RESP_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RESP_BULK_BYTES: usize = 32 * 1024;

#[derive(Debug)]
pub struct RedisEventBus {
    client: Mutex<Option<TcpStream>>,
    pub channel: &'static str,
    pub origin: String,
    addr: String,
    auth: Option<String>,
}

impl RedisEventBus {
    pub fn new(url: &str) -> io::Result<Self> {
        Self::with_origin(url, origin_id())
    }

    pub fn with_origin(url: &str, origin: impl Into<String>) -> io::Result<Self> {
        let (addr, auth) = parse_redis_url(url)?;
        Ok(Self {
            client: Mutex::new(None),
            channel: CHANNEL,
            origin: origin.into(),
            addr,
            auth,
        })
    }

    /// Connect (with `AUTH` when the URL carries a password) and verify the
    /// peer answers `PING`. Used as the startup kill-switch probe.
    pub async fn probe(&self) -> io::Result<()> {
        let mut stream = self.connect_stream().await?;
        stream.write_all(&encode_command(&["PING"])).await?;
        let reply = drain_line(&mut stream).await?;
        if reply.starts_with('-') {
            return Err(invalid_data(format!("redis PING rejected: {reply}")));
        }
        Ok(())
    }

    /// Publish one payload (lazily connecting/reconnecting). The wire value is
    /// an envelope JSON: `{"origin": <id>, "payload": <payload>}`.
    pub async fn publish(&self, payload: &str) -> io::Result<()> {
        let envelope = envelope(&self.origin, payload);
        let bytes = encode_command(&["PUBLISH", self.channel, &envelope]);
        let mut guard = self.client.lock().await;
        if guard.is_none() {
            *guard = Some(self.connect_stream().await?);
        }
        let Some(stream) = guard.as_mut() else {
            *guard = None;
            return Err(invalid_data(
                "redis stream unavailable after connect".to_string(),
            ));
        };
        if let Err(e) = stream.write_all(&bytes).await {
            *guard = None;
            return Err(e);
        }
        match drain_line(stream).await {
            Ok(reply) if reply.starts_with('-') => {
                Err(invalid_data(format!("redis PUBLISH rejected: {reply}")))
            }
            Ok(_) => Ok(()),
            Err(e) => {
                *guard = None;
                Err(e)
            }
        }
    }

    async fn connect_stream(&self) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect(&self.addr).await?;
        if let Some(password) = &self.auth {
            stream
                .write_all(&encode_command(&["AUTH", password]))
                .await?;
            let reply = drain_line(&mut stream).await?;
            if reply.starts_with('-') {
                return Err(invalid_data(format!("redis AUTH rejected: {reply}")));
            }
        }
        Ok(stream)
    }

    /// Subscribe and forward other processes' events into `events_tx`.
    /// Runs forever: on any IO/parse error it logs, backs off 1s, reconnects.
    /// Never panics; own-origin echoes are dropped (see `extract_payload`).
    pub async fn subscribe_loop(self: Arc<Self>, events_tx: broadcast::Sender<String>) {
        loop {
            if let Err(e) = self.subscribe_once(&events_tx).await {
                tracing::warn!(error = %e, "redis event subscription lost, retrying in 1s");
            }
            tokio::time::sleep(BACKOFF).await;
        }
    }

    async fn subscribe_once(&self, events_tx: &broadcast::Sender<String>) -> io::Result<()> {
        let mut stream = self.connect_stream().await?;
        stream
            .write_all(&encode_command(&["SUBSCRIBE", self.channel]))
            .await?;
        let mut parser = RespParser::default();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "redis closed subscription connection",
                ));
            }
            parser
                .feed(&buf[..n])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            while let Some(frame) = parser
                .next_frame()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            {
                // `message` frames are [message, channel, envelope]; the
                // `subscribe` confirmation and anything else is ignored.
                if frame.len() == 3
                    && frame[0].as_deref() == Some(b"message".as_slice())
                    && frame[1].as_deref() == Some(self.channel.as_bytes())
                {
                    let raw = String::from_utf8_lossy(frame[2].as_deref().unwrap_or_default());
                    if let Some(payload) = extract_payload(&raw, &self.origin) {
                        let _ = events_tx.send(payload);
                    }
                }
            }
        }
    }
}

/// Background publisher: drains the mpsc queue fed by `emit_event` and
/// publishes each payload. Errors are logged with a 1s backoff; never panics.
pub async fn publish_loop(bus: Arc<RedisEventBus>, mut rx: mpsc::UnboundedReceiver<String>) {
    while let Some(payload) = rx.recv().await {
        if let Err(e) = bus.publish(&payload).await {
            tracing::warn!(error = %e, "redis event publish failed, backing off 1s");
            tokio::time::sleep(BACKOFF).await;
        }
    }
}

fn invalid_data(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn origin_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Parse `redis://[user[:pass]@]host[:port][/db]` (or a bare `host[:port]`).
/// Returns `(host:port, Option<password>)`. TLS (`rediss://`) is unsupported.
pub fn parse_redis_url(url: &str) -> io::Result<(String, Option<String>)> {
    let url = url.trim();
    if let Some(rest) = url.strip_prefix("rediss://") {
        let _ = rest;
        return Err(invalid_data(
            "rediss:// (TLS) redis URLs are not supported".into(),
        ));
    }
    let rest = url.strip_prefix("redis://").unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(invalid_data("redis URL missing host".into()));
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, authority),
    };
    let auth = userinfo.and_then(|user| {
        let pass = user.split_once(':').map(|(_, p)| p).unwrap_or(user);
        if pass.is_empty() {
            None
        } else {
            Some(pass.to_string())
        }
    });
    let addr = if hostport.starts_with('[') && hostport.ends_with(']') {
        format!("{hostport}:6379") // bare IPv6 literal without port
    } else if hostport.contains(':') {
        hostport.to_string()
    } else {
        format!("{hostport}:6379")
    };
    Ok((addr, auth))
}

/// Encode a command as a RESP array of bulk strings.
pub fn encode_command(parts: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", parts.len()).into_bytes();
    for part in parts {
        out.extend_from_slice(format!("${}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

pub fn envelope(origin: &str, payload: &str) -> String {
    serde_json::json!({"origin": origin, "payload": payload}).to_string()
}

/// Extract the payload from an envelope, returning `None` for own-origin
/// echoes (dedupe) and for malformed/foreign messages.
pub fn extract_payload(message: &str, own_origin: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(message).ok()?;
    if v.get("origin")?.as_str()? == own_origin {
        return None;
    }
    v.get("payload")?.as_str().map(str::to_string)
}

/// Read one CRLF-terminated reply line (publish/auth replies are one line).
async fn drain_line(stream: &mut TcpStream) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 128];
    for _ in 0..16 {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "redis closed connection awaiting reply",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(2).position(|w| w == b"\r\n") {
            return Ok(String::from_utf8_lossy(&buf[..end]).into_owned());
        }
    }
    Err(invalid_data(
        "redis reply exceeded 2KiB without CRLF".into(),
    ))
}

/// Incremental RESP parser for flat arrays of bulk/simple/integer elements.
/// Incomplete frames yield `None` and stay buffered (split feeds are safe);
/// malformed bytes are an `Err` (caller reconnects).
#[derive(Default)]
pub struct RespParser {
    buf: Vec<u8>,
}

impl RespParser {
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), String> {
        let new_len = self
            .buf
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| "RESP buffer length overflow".to_string())?;

        if new_len > MAX_RESP_BUFFER_BYTES {
            return Err(format!(
                "RESP buffer exceeds {} byte limit",
                MAX_RESP_BUFFER_BYTES
            ));
        }

        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn next_frame(&mut self) -> Result<Option<Vec<Option<Vec<u8>>>>, String> {
        match try_parse_frame(&self.buf)? {
            Some((frame, consumed)) => {
                self.buf.drain(..consumed);
                Ok(Some(frame))
            }
            None => Ok(None),
        }
    }
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    buf[from..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|i| from + i)
}

type RespElement = Option<Vec<u8>>;
type RespFrame = Vec<RespElement>;
type RespParseResult<T> = Result<Option<(T, usize)>, String>;

fn try_parse_frame(buf: &[u8]) -> RespParseResult<RespFrame> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf[0] != b'*' {
        return Err(format!("expected RESP array, got byte {:#04x}", buf[0]));
    }
    let Some(header_end) = find_crlf(buf, 1) else {
        return Ok(None);
    };
    let count_str = std::str::from_utf8(&buf[1..header_end])
        .map_err(|_| "RESP array length is not UTF-8".to_string())?;
    let count: usize = count_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid RESP array length: {count_str:?}"))?;
    if count > 1024 {
        return Err(format!("RESP array length {count} exceeds sanity cap"));
    }
    let mut pos = header_end + 2;
    let mut frame = Vec::with_capacity(count);
    for _ in 0..count {
        match try_parse_element(buf, pos)? {
            Some((element, consumed)) => {
                frame.push(element);
                pos += consumed;
            }
            None => return Ok(None),
        }
    }
    Ok(Some((frame, pos)))
}

fn try_parse_element(buf: &[u8], pos: usize) -> RespParseResult<RespElement> {
    if pos >= buf.len() {
        return Ok(None);
    }

    match buf[pos] {
        b'$' => {
            let Some(line_end) = find_crlf(buf, pos + 1) else {
                return Ok(None);
            };

            let len_str = std::str::from_utf8(&buf[pos + 1..line_end])
                .map_err(|_| "RESP bulk length is not UTF-8".to_string())?;

            let len: i64 = len_str
                .trim()
                .parse()
                .map_err(|_| format!("invalid RESP bulk length: {len_str:?}"))?;

            if len == -1 {
                return Ok(Some((None, line_end + 2 - pos)));
            }

            if len < -1 {
                return Err(format!("invalid RESP bulk length: {len}"));
            }

            let len = len as usize;

            if len > MAX_RESP_BULK_BYTES {
                return Err(format!(
                    "RESP bulk length {len} exceeds {} byte limit",
                    MAX_RESP_BULK_BYTES
                ));
            }

            let data_start = line_end + 2;

            let frame_end = data_start
                .checked_add(len)
                .and_then(|end| end.checked_add(2))
                .ok_or_else(|| "RESP bulk frame length overflow".to_string())?;

            if buf.len() < frame_end {
                return Ok(None);
            }

            if &buf[frame_end - 2..frame_end] != b"\r\n" {
                return Err("RESP bulk string missing trailing CRLF".to_string());
            }

            Ok(Some((
                Some(buf[data_start..data_start + len].to_vec()),
                frame_end - pos,
            )))
        }

        b'+' | b'-' | b':' => {
            let Some(line_end) = find_crlf(buf, pos + 1) else {
                return Ok(None);
            };

            Ok(Some((
                Some(buf[pos + 1..line_end].to_vec()),
                line_end + 2 - pos,
            )))
        }

        other => Err(format!("unsupported RESP element prefix byte {other:#04x}")),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::sync::broadcast;

    #[test]
    fn encode_publish_bytes_exact() {
        assert_eq!(
            encode_command(&["PUBLISH", "scopegate.events", "hello"]),
            b"*3\r\n$7\r\nPUBLISH\r\n$16\r\nscopegate.events\r\n$5\r\nhello\r\n".to_vec()
        );
    }

    #[test]
    fn encode_subscribe_and_ping_bytes_exact() {
        assert_eq!(
            encode_command(&["SUBSCRIBE", "scopegate.events"]),
            b"*2\r\n$9\r\nSUBSCRIBE\r\n$16\r\nscopegate.events\r\n".to_vec()
        );
        assert_eq!(encode_command(&["PING"]), b"*1\r\n$4\r\nPING\r\n".to_vec());
        assert_eq!(
            encode_command(&["AUTH", "pw"]),
            b"*2\r\n$4\r\nAUTH\r\n$2\r\npw\r\n".to_vec()
        );
    }

    #[test]
    fn envelope_roundtrip_and_origin_dedupe() {
        let payload = r#"{"kind":"gateway.event","message":"hi"}"#;
        let env = envelope("origin-a", payload);
        assert_eq!(extract_payload(&env, "origin-b"), Some(payload.to_string()));
        assert_eq!(extract_payload(&env, "origin-a"), None);
        assert_eq!(extract_payload("not json", "origin-b"), None);
        assert_eq!(extract_payload(r#"{"origin":"x"}"#, "origin-b"), None);
        assert_eq!(extract_payload(r#"{"payload":"y"}"#, "origin-b"), None);
    }

    #[test]
    fn parse_redis_url_variants() {
        let cases: Vec<(&str, (&str, Option<&str>))> = vec![
            ("redis://127.0.0.1:6379", ("127.0.0.1:6379", None)),
            ("redis://localhost", ("localhost:6379", None)),
            ("redis://localhost:6380/2", ("localhost:6380", None)),
            ("127.0.0.1:6379", ("127.0.0.1:6379", None)),
            (
                "redis://:secret@127.0.0.1:6380/0",
                ("127.0.0.1:6380", Some("secret")),
            ),
            (
                "redis://user:pass@redis-host",
                ("redis-host:6379", Some("pass")),
            ),
            ("redis://[::1]", ("[::1]:6379", None)),
            ("redis://[::1]:6380", ("[::1]:6380", None)),
        ];
        for (url, expected) in cases {
            let (addr, auth) = parse_redis_url(url).unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(
                (addr.as_str(), auth.as_deref()),
                (expected.0, expected.1),
                "url={url}"
            );
        }
        assert!(parse_redis_url("").is_err());
        assert!(parse_redis_url("redis://").is_err());
        assert!(parse_redis_url("rediss://127.0.0.1:6379").is_err());
    }

    const MESSAGE_FRAME: &[u8] =
        b"*3\r\n$7\r\nmessage\r\n$16\r\nscopegate.events\r\n$5\r\nhello\r\n";

    #[test]
    fn parser_message_frame() {
        let mut p = RespParser::default();
        p.feed(MESSAGE_FRAME).expect("feed succeeds");
        let frame = p.next_frame().expect("frame parses").expect("complete");
        assert_eq!(
            frame,
            vec![
                Some(b"message".to_vec()),
                Some(b"scopegate.events".to_vec()),
                Some(b"hello".to_vec()),
            ]
        );
        assert!(p.next_frame().unwrap().is_none());
    }

    #[test]
    fn parser_handles_byte_by_byte_split_feeds() {
        let mut p = RespParser::default();
        let mut frame = None;
        for (i, byte) in MESSAGE_FRAME.iter().enumerate() {
            p.feed(&[*byte]).expect("feed succeeds");
            frame = p.next_frame().expect("no parse error mid-frame");
            if i + 1 < MESSAGE_FRAME.len() {
                assert!(frame.is_none(), "completed early at byte {i}");
            }
        }
        assert_eq!(
            frame.expect("frame at final byte")[2],
            Some(b"hello".to_vec())
        );
    }

    #[test]
    fn parser_subscribe_confirmation_with_integer() {
        let mut p = RespParser::default();
        p.feed(b"*3\r\n$9\r\nsubscribe\r\n$16\r\nscopegate.events\r\n:1\r\n")
            .expect("feed succeeds");
        let frame = p.next_frame().unwrap().expect("complete");
        assert_eq!(frame[0], Some(b"subscribe".to_vec()));
        assert_eq!(frame[2], Some(b"1".to_vec()));
    }

    #[test]
    fn parser_two_frames_in_one_feed_and_simple_string() {
        let mut p = RespParser::default();

        p.feed(b"+PONG\r\n").expect("feed succeeds");

        // Bare simple strings are not frames.
        assert!(p.next_frame().is_err());

        let mut p = RespParser::default();

        p.feed(MESSAGE_FRAME).expect("feed succeeds");

        p.feed(b"*3\r\n$7\r\nmessage\r\n$16\r\nscopegate.events\r\n$3\r\nbye\r\n")
            .expect("feed succeeds");

        let first = p.next_frame().unwrap().expect("first");
        let second = p.next_frame().unwrap().expect("second");

        assert_eq!(first[2], Some(b"hello".to_vec()));
        assert_eq!(second[2], Some(b"bye".to_vec()));
    }

    #[test]
    fn parser_incomplete_is_none_malformed_is_err() {
        let mut p = RespParser::default();

        p.feed(b"*3\r\n$7\r\nmess").expect("feed succeeds");

        assert!(p.next_frame().unwrap().is_none());

        let mut p = RespParser::default();

        p.feed(b"*2\r\n$abc\r\nxx\r\n").expect("feed succeeds");

        assert!(p.next_frame().is_err());
    }
    #[test]
    fn parser_rejects_oversized_buffer() {
        let mut p = RespParser::default();
        let data = vec![b'x'; MAX_RESP_BUFFER_BYTES + 1];

        assert!(p.feed(&data).is_err());
        assert!(p.buf.len() <= MAX_RESP_BUFFER_BYTES);
    }

    #[test]
    fn parser_rejects_oversized_bulk_length() {
        let mut p = RespParser::default();

        p.feed(b"*1\r\n$32769\r\n").expect("feed succeeds");

        assert!(p.next_frame().is_err());
    }

    #[test]
    fn parser_rejects_invalid_negative_bulk_length() {
        let mut p = RespParser::default();

        p.feed(b"*1\r\n$-2\r\n").expect("feed succeeds");

        assert!(p.next_frame().is_err());
    }

    #[test]
    fn parser_accepts_bulk_at_limit() {
        let mut p = RespParser::default();

        let mut data = format!("*1\r\n${}\r\n", MAX_RESP_BULK_BYTES).into_bytes();
        data.extend(vec![b'a'; MAX_RESP_BULK_BYTES]);
        data.extend_from_slice(b"\r\n");

        p.feed(&data).expect("feed succeeds");

        let frame = p.next_frame().expect("parse succeeds").expect("complete");

        assert_eq!(frame[0].as_ref().map(Vec::len), Some(MAX_RESP_BULK_BYTES));
    }
    /// Env-gated live test: two buses on one Redis; A publishes, B (and only
    /// B) receives. Skips green when `SCOPEGATE_REDIS_URL` is unset.
    #[tokio::test]
    async fn redis_live_fanout_two_buses() {
        let url = match std::env::var("SCOPEGATE_REDIS_URL") {
            Ok(v) if !v.trim().is_empty() => v,
            _ => {
                eprintln!("skip: SCOPEGATE_REDIS_URL unset");
                return;
            }
        };
        let a =
            Arc::new(RedisEventBus::with_origin(&url, format!("test-a-{}", origin_id())).unwrap());
        let b =
            Arc::new(RedisEventBus::with_origin(&url, format!("test-b-{}", origin_id())).unwrap());
        let (tx_a, _) = broadcast::channel::<String>(16);
        let (tx_b, _) = broadcast::channel::<String>(16);
        let mut rx_a = tx_a.subscribe();
        let mut rx_b = tx_b.subscribe();
        let sub_a = tokio::spawn(a.clone().subscribe_loop(tx_a));
        let sub_b = tokio::spawn(b.clone().subscribe_loop(tx_b));
        // Let both SUBSCRIBE commands land before publishing.
        tokio::time::sleep(Duration::from_millis(300)).await;

        let payload = r#"{"kind":"test.fanout","message":"hello-b"}"#;
        // Republish until B receives (absorbs any residual subscribe race).
        let mut received = None;
        for _ in 0..25 {
            a.publish(payload).await.expect("publish to redis");
            match tokio::time::timeout(Duration::from_millis(200), rx_b.recv()).await {
                Ok(Ok(msg)) => {
                    received = Some(msg);
                    break;
                }
                Ok(Err(e)) => panic!("b broadcast recv error: {e}"),
                Err(_) => continue,
            }
        }
        assert_eq!(
            received.as_deref(),
            Some(payload),
            "B must receive A's event"
        );

        // A must not receive its own echo (origin dedupe).
        tokio::time::sleep(Duration::from_millis(300)).await;
        match tokio::time::timeout(Duration::from_millis(300), rx_a.recv()).await {
            Err(_) => {}
            Ok(Ok(msg)) => panic!("A received its own echo: {msg}"),
            Ok(Err(e)) => panic!("a broadcast recv error: {e}"),
        }
        sub_a.abort();
        sub_b.abort();
    }
}
