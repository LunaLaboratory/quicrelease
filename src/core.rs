use crate::routing::{Route, RouteKind, RoutingTable};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderValue};
use http::{Method, StatusCode};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

pub type HttpClient = hyper_util::client::legacy::Client<
    hyper_util::client::legacy::connect::HttpConnector,
    StreamBody,
>;

pub fn normalize_host(authority: &str) -> String {
    let a = authority.trim();
    let host = if let Some(rest) = a.strip_prefix('[') {
        match rest.find(']') {
            Some(end) => &rest[..end],
            None => rest,
        }
    } else {
        match a.rfind(':') {
            Some(i) if !a[i + 1..].is_empty() && a[i + 1..].chars().all(|c| c.is_ascii_digit()) => {
                &a[..i]
            }
            _ => a,
        }
    };
    host.trim_end_matches('.').to_lowercase()
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn unsafe_path(path: &str) -> bool {
    for seg in path.split('/') {
        if seg == ".." || seg.contains('\\') {
            return true;
        }
    }
    false
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "proxy-authorization",
    "proxy-authenticate",
];

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name)
}

/// One-shot body for small payloads (control client, tests).
pub struct OnceBody {
    data: Option<Bytes>,
}

impl OnceBody {
    pub fn new(data: Bytes) -> Self {
        Self { data: Some(data) }
    }
}

impl http_body::Body for OnceBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.data.take() {
            Some(d) => Poll::Ready(Some(Ok(http_body::Frame::data(d)))),
            None => Poll::Ready(None),
        }
    }
}

pub type BoxErrorStream = Pin<
    Box<
        dyn futures_util::Stream<Item = Result<Bytes, Box<dyn std::error::Error + Send + Sync>>>
            + Send,
    >,
>;

/// Streaming body used end-to-end (static files, proxy responses/requests).
pub enum StreamBody {
    Empty,
    Once(Option<Bytes>),
    Stream(BoxErrorStream),
}

impl StreamBody {
    pub fn empty() -> Self {
        StreamBody::Empty
    }
    pub fn from_bytes(b: Bytes) -> Self {
        StreamBody::Once(Some(b))
    }
    pub fn from_file_range(file: tokio::fs::File, take: u64) -> Self {
        let stream =
            futures_util::stream::unfold((file, take), |(mut f, mut remaining)| async move {
                if remaining == 0 {
                    return None;
                }
                use tokio::io::AsyncReadExt as _;
                let want = remaining.min(16384) as usize;
                let mut buf = vec![0u8; want];
                match f.read(&mut buf).await {
                    Ok(0) => None,
                    Ok(n) => {
                        buf.truncate(n);
                        remaining -= n as u64;
                        Some((
                            Ok::<Bytes, Box<dyn std::error::Error + Send + Sync>>(Bytes::from(buf)),
                            (f, remaining),
                        ))
                    }
                    Err(e) => Some((
                        Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>),
                        (f, 0),
                    )),
                }
            });
        StreamBody::Stream(Box::pin(stream))
    }
    pub fn from_any_body<B>(body: B) -> Self
    where
        B: http_body::Body<Data = Bytes> + Unpin + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let stream = futures_util::stream::unfold(body, |mut b| async move {
            let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut b).poll_frame(cx)).await;
            match frame {
                Some(Ok(f)) => match f.into_data() {
                    Ok(d) => Some((Ok(d), b)),
                    Err(_) => Some((Ok(Bytes::new()), b)),
                },
                Some(Err(e)) => Some((Err(e.into()), b)),
                None => None,
            }
        });
        StreamBody::Stream(Box::pin(stream))
    }
}

impl http_body::Body for StreamBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            StreamBody::Empty => Poll::Ready(None),
            StreamBody::Once(slot) => match slot.take() {
                Some(d) => Poll::Ready(Some(Ok(http_body::Frame::data(d)))),
                None => Poll::Ready(None),
            },
            StreamBody::Stream(s) => match futures_util::StreamExt::poll_next_unpin(s, cx) {
                Poll::Ready(Some(Ok(b))) => Poll::Ready(Some(Ok(http_body::Frame::data(b)))),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

pub async fn collect_body<B>(mut body: B) -> Bytes
where
    B: http_body::Body<Data = Bytes> + Unpin,
{
    let mut out = Bytes::new();
    loop {
        let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await;
        match frame {
            Some(Ok(f)) => {
                if let Ok(data) = f.into_data() {
                    let mut v = out.to_vec();
                    v.extend_from_slice(&data);
                    out = Bytes::from(v);
                }
            }
            Some(Err(_)) => break,
            None => break,
        }
    }
    out
}

pub struct CoreCtx {
    pub table: Arc<ArcSwap<RoutingTable>>,
    pub client: HttpClient,
    pub alt_svc: bool,
    pub http3_port: u16,
    pub first_byte_timeout: Duration,
}

pub struct CoreRequest {
    pub method: Method,
    pub path_and_query: String,
    pub authority: Option<String>,
    pub headers: HeaderMap,
    pub body: StreamBody,
    pub proto: &'static str,
    pub peer: IpAddr,
}

pub struct CoreResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: StreamBody,
}

pub fn resolve_route(ctx: &CoreCtx, host_raw: &str) -> Option<Arc<Route>> {
    let host = normalize_host(host_raw);
    ctx.table.load().resolve(&host)
}

fn base_headers(ctx: &CoreCtx, proto: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(proto) {
        h.insert("x-qr-proto", v);
    }
    if ctx.alt_svc && proto == "http1" {
        if let Ok(v) = HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", ctx.http3_port)) {
            h.insert("alt-svc", v);
        }
    }
    h
}

fn text_response(status: StatusCode, text: &str, mut headers: HeaderMap) -> CoreResponse {
    headers.insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    CoreResponse {
        status,
        headers,
        body: StreamBody::from_bytes(Bytes::from(text.to_string())),
    }
}

pub async fn handle(ctx: &CoreCtx, mut req: CoreRequest) -> CoreResponse {
    let host_header = req
        .authority
        .clone()
        .or_else(|| {
            req.headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();
    let host = normalize_host(&host_header);
    let base = base_headers(ctx, req.proto);

    if host == "localhost" || host == "127.0.0.1" || host == "::1" {
        return text_response(
            StatusCode::OK,
            &format!("quicrelease ok proto={}\n", req.proto),
            base,
        );
    }

    let route = match ctx.table.load().resolve(&host) {
        Some(r) => r,
        None => return text_response(StatusCode::NOT_FOUND, "not found\n", base),
    };

    match &route.kind {
        RouteKind::Static {
            root,
            spa_fallback,
            cache_control,
        } => {
            handle_static(
                req.method.clone(),
                req.headers.clone(),
                req.path_and_query.clone(),
                root.clone(),
                *spa_fallback,
                cache_control.clone(),
                base,
            )
            .await
        }
        RouteKind::Proxy {
            upstream_base,
            preserve_host,
            ..
        } => {
            let upstream_base = upstream_base.clone();
            let preserve_host = *preserve_host;
            let body = take_body(&mut req);
            handle_proxy(
                ctx,
                req.method.clone(),
                req.path_and_query.clone(),
                req.headers.clone(),
                body,
                upstream_base,
                preserve_host,
                host_header.clone(),
                req.peer,
                req.proto,
                base,
            )
            .await
        }
    }
}

async fn hash_file(path: &Path) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let mut f = tokio::fs::File::open(path).await.ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = f.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

enum RangeOutcome {
    Full,
    Partial(u64, u64),
    Unsatisfiable,
}

fn parse_range(value: &str, len: u64) -> RangeOutcome {
    let Some(rest) = value.strip_prefix("bytes=") else {
        return RangeOutcome::Full;
    };
    let rest = rest.trim();
    if rest.contains(',') {
        return RangeOutcome::Full; // multi-range ignored by design (200 full)
    }
    let Some((start_s, end_s)) = rest.split_once('-') else {
        return RangeOutcome::Full;
    };
    let (start_s, end_s) = (start_s.trim(), end_s.trim());
    if start_s.is_empty() {
        // suffix range
        let Ok(suffix) = end_s.parse::<u64>() else {
            return RangeOutcome::Full;
        };
        if suffix == 0 || len == 0 {
            return RangeOutcome::Unsatisfiable;
        }
        let start = len.saturating_sub(suffix);
        return RangeOutcome::Partial(start, len - start);
    }
    let Ok(start) = start_s.parse::<u64>() else {
        return RangeOutcome::Full;
    };
    if start >= len {
        return RangeOutcome::Unsatisfiable;
    }
    if end_s.is_empty() {
        return RangeOutcome::Partial(start, len - start);
    }
    let Ok(mut end) = end_s.parse::<u64>() else {
        return RangeOutcome::Full;
    };
    if end < start {
        return RangeOutcome::Unsatisfiable;
    }
    if end >= len {
        end = len - 1;
    }
    RangeOutcome::Partial(start, end - start + 1)
}

#[allow(clippy::too_many_arguments)]
async fn serve_file(
    method: Method,
    req_headers: HeaderMap,
    file_path: PathBuf,
    cache_control_override: Option<String>,
    mut headers: HeaderMap,
) -> CoreResponse {
    let meta = match tokio::fs::metadata(&file_path).await {
        Ok(m) => m,
        Err(_) => return text_response(StatusCode::NOT_FOUND, "not found\n", headers),
    };
    let len = meta.len();
    let mtime = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    let etag_full = match hash_file(&file_path).await {
        Some(h) => format!("\"{}\"", &h[..16.min(h.len())]),
        None => return text_response(StatusCode::NOT_FOUND, "not found\n", headers),
    };
    let is_html = file_path.extension().and_then(|e| e.to_str()) == Some("html");
    let cache_value = cache_control_override.unwrap_or_else(|| {
        if is_html {
            "no-cache".to_string()
        } else {
            "public, max-age=0, must-revalidate".to_string()
        }
    });
    if let Ok(v) = HeaderValue::from_str(&cache_value) {
        headers.insert("cache-control", v);
    }
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(v) = HeaderValue::from_str(&etag_full) {
        headers.insert("etag", v.clone());
    }
    if let Ok(v) = HeaderValue::from_str(&httpdate::fmt_http_date(mtime)) {
        headers.insert("last-modified", v);
    }
    let mime = mime_guess::from_path(&file_path).first_or_octet_stream();
    if let Ok(v) = HeaderValue::from_str(mime.as_ref()) {
        headers.insert("content-type", v);
    }

    // Conditional requests (If-None-Match takes precedence over If-Modified-Since)
    let inm = req_headers
        .get("if-none-match")
        .and_then(|v| v.to_str().ok());
    if let Some(inm) = inm {
        let matched = inm.split(',').any(|part| {
            let p = part.trim().strip_prefix("W/").unwrap_or(part.trim());
            p == etag_full
        });
        if matched {
            return CoreResponse {
                status: StatusCode::NOT_MODIFIED,
                headers,
                body: StreamBody::empty(),
            };
        }
    } else if let Some(ims) = req_headers
        .get("if-modified-since")
        .and_then(|v| v.to_str().ok())
    {
        if let Ok(ims_t) = httpdate::parse_http_date(ims) {
            let mtime_secs = mtime
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let ims_secs = ims_t
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if mtime_secs <= ims_secs {
                return CoreResponse {
                    status: StatusCode::NOT_MODIFIED,
                    headers,
                    body: StreamBody::empty(),
                };
            }
        }
    }

    // Range
    let mut start: u64 = 0;
    let mut take: u64 = len;
    if let Some(range_h) = req_headers.get("range").and_then(|v| v.to_str().ok()) {
        match parse_range(range_h, len) {
            RangeOutcome::Unsatisfiable => {
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{len}")) {
                    headers.insert("content-range", v);
                }
                return CoreResponse {
                    status: StatusCode::RANGE_NOT_SATISFIABLE,
                    headers,
                    body: StreamBody::empty(),
                };
            }
            RangeOutcome::Partial(s, t) => {
                start = s;
                take = t;
                if let Ok(v) = HeaderValue::from_str(&format!("bytes {}-{}/{}", s, s + t - 1, len))
                {
                    headers.insert("content-range", v);
                }
            }
            RangeOutcome::Full => {}
        }
    }
    if let Ok(v) = HeaderValue::from_str(&take.to_string()) {
        headers.insert("content-length", v);
    }
    if method == Method::HEAD {
        return CoreResponse {
            status: StatusCode::OK,
            headers,
            body: StreamBody::empty(),
        };
    }
    let mut file = match tokio::fs::File::open(&file_path).await {
        Ok(f) => f,
        Err(_) => return text_response(StatusCode::NOT_FOUND, "not found\n", headers),
    };
    if start > 0 {
        use tokio::io::AsyncSeekExt;
        let _ = file.seek(std::io::SeekFrom::Start(start)).await;
    }
    CoreResponse {
        status: StatusCode::OK,
        headers,
        body: StreamBody::from_file_range(file, take),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_static(
    method: Method,
    req_headers: HeaderMap,
    path_and_query: String,
    root: PathBuf,
    spa_fallback: bool,
    cache_control: Option<String>,
    headers: HeaderMap,
) -> CoreResponse {
    let path_only = path_and_query.split('?').next().unwrap_or("/");
    let query = path_and_query.split_once('?').map(|(_, q)| q);
    let decoded = pct_decode(path_only);
    if unsafe_path(&decoded) {
        return text_response(StatusCode::NOT_FOUND, "not found\n", headers);
    }
    let rel = decoded.trim_start_matches('/');
    let mut candidate = root.join(rel);
    if rel.is_empty() {
        candidate = candidate.join("index.html");
    }
    // directory handling
    if let Ok(meta) = tokio::fs::metadata(&candidate).await {
        if meta.is_dir() {
            if !decoded.ends_with('/') {
                let mut loc = format!("{decoded}/");
                if let Some(q) = query {
                    loc.push('?');
                    loc.push_str(q);
                }
                let mut h = headers;
                if let Ok(v) = HeaderValue::from_str(&loc) {
                    h.insert(http::header::LOCATION, v);
                }
                return CoreResponse {
                    status: StatusCode::MOVED_PERMANENTLY,
                    headers: h,
                    body: StreamBody::empty(),
                };
            }
            candidate = candidate.join("index.html");
        }
    }
    let root_canon = match tokio::fs::canonicalize(&root).await {
        Ok(p) => p,
        Err(_) => return text_response(StatusCode::NOT_FOUND, "not found\n", headers),
    };
    let canon = match tokio::fs::canonicalize(&candidate).await {
        Ok(p) => p,
        Err(_) => {
            // SPA fallback: GET/HEAD + Accept html + extensionless last segment
            let last_seg = decoded.rsplit('/').next().unwrap_or("");
            let accept_html = req_headers
                .get(http::header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.contains("text/html"))
                .unwrap_or(false);
            if spa_fallback
                && (method == Method::GET || method == Method::HEAD)
                && accept_html
                && !last_seg.contains('.')
            {
                let idx = root.join("index.html");
                if let Ok(c) = tokio::fs::canonicalize(&idx).await {
                    if c.starts_with(&root_canon) {
                        return serve_file(method, req_headers, c, cache_control, headers).await;
                    }
                }
            }
            return text_response(StatusCode::NOT_FOUND, "not found\n", headers);
        }
    };
    if !canon.starts_with(&root_canon) {
        return text_response(StatusCode::NOT_FOUND, "not found\n", headers);
    }
    serve_file(method, req_headers, canon, cache_control, headers).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_proxy(
    ctx: &CoreCtx,
    method: Method,
    path_and_query: String,
    headers_in: HeaderMap,
    body: StreamBody,
    upstream_base: String,
    preserve_host: bool,
    host_header: String,
    peer: IpAddr,
    proto: &'static str,
    mut headers: HeaderMap,
) -> CoreResponse {
    let cf_ip = headers_in
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let client_ip = cf_ip.clone().unwrap_or_else(|| peer.to_string());
    let fwd_proto = if cf_ip.is_some() || proto == "h3" {
        "https"
    } else {
        "http"
    };

    let uri_str = format!("{}{}", upstream_base.trim_end_matches('/'), path_and_query);
    let uri: http::Uri = match uri_str.parse() {
        Ok(u) => u,
        Err(_) => return text_response(StatusCode::BAD_GATEWAY, "bad upstream uri\n", headers),
    };

    let mut req_headers = HeaderMap::new();
    for (k, v) in headers_in.iter() {
        let name = k.as_str().to_lowercase();
        if is_hop_by_hop(&name) || name.starts_with("x-forwarded-") || name == "host" {
            continue;
        }
        // append: 同名ヘッダ (Cookie 等) の複数値を潰さない
        req_headers.append(k.clone(), v.clone());
    }
    if preserve_host {
        if let Ok(v) = HeaderValue::from_str(&host_header) {
            req_headers.insert(http::header::HOST, v);
        }
    }
    if let Ok(v) = HeaderValue::from_str(&client_ip) {
        req_headers.insert("x-forwarded-for", v);
    }
    if let Ok(v) = HeaderValue::from_str(&host_header) {
        req_headers.insert("x-forwarded-host", v);
    }
    req_headers.insert(
        "x-forwarded-proto",
        HeaderValue::from_str(fwd_proto).unwrap_or(HeaderValue::from_static("http")),
    );

    let mut out_req = http::Request::builder()
        .method(method.clone())
        .uri(uri)
        .body(body)
        .expect("proxy request build");
    *out_req.headers_mut() = req_headers;

    let resp_result =
        tokio::time::timeout(ctx.first_byte_timeout, ctx.client.request(out_req)).await;
    let resp = match resp_result {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            tracing::warn!("proxy upstream error: {e}");
            return text_response(StatusCode::BAD_GATEWAY, "bad gateway\n", headers);
        }
        Err(_) => {
            return text_response(StatusCode::GATEWAY_TIMEOUT, "gateway timeout\n", headers);
        }
    };
    let status = resp.status();
    for (k, v) in resp.headers().iter() {
        let name = k.as_str().to_lowercase();
        if is_hop_by_hop(&name) {
            continue;
        }
        // append: Set-Cookie は複数行が正常なため、同名ヘッダを置換しない
        headers.append(k.clone(), v.clone());
    }
    if method == Method::HEAD {
        return CoreResponse {
            status,
            headers,
            body: StreamBody::empty(),
        };
    }
    CoreResponse {
        status,
        headers,
        body: StreamBody::from_any_body(resp.into_body()),
    }
}

pub fn take_body(req: &mut CoreRequest) -> StreamBody {
    std::mem::replace(&mut req.body, StreamBody::empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_cases() {
        assert_eq!(
            normalize_host("Example.Example.COM:443"),
            "example.example.com"
        );
        assert_eq!(
            normalize_host("example.example.com."),
            "example.example.com"
        );
        assert_eq!(normalize_host("[::1]:12903"), "::1");
        assert_eq!(normalize_host("127.0.0.1:12900"), "127.0.0.1");
    }

    #[test]
    fn unsafe_cases() {
        assert!(unsafe_path("/../etc/passwd"));
        assert!(unsafe_path("/a\\b"));
        assert!(!unsafe_path("/a/b.css"));
    }

    #[test]
    fn range_cases() {
        assert!(matches!(
            parse_range("bytes=0-99", 200),
            RangeOutcome::Partial(0, 100)
        ));
        assert!(matches!(
            parse_range("bytes=150-", 200),
            RangeOutcome::Partial(150, 50)
        ));
        assert!(matches!(
            parse_range("bytes=-50", 200),
            RangeOutcome::Partial(150, 50)
        ));
        assert!(matches!(
            parse_range("bytes=200-", 200),
            RangeOutcome::Unsatisfiable
        ));
        assert!(matches!(
            parse_range("bytes=0-1,5-6", 200),
            RangeOutcome::Full
        ));
        assert!(matches!(parse_range("garbage", 200), RangeOutcome::Full));
    }
}
