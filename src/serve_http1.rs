use crate::core::{self, CoreRequest, StreamBody};
use crate::daemon::Daemon;
use crate::routing::RouteKind;
use http::header::{HeaderMap, HeaderValue};
use http::{Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

struct ConnGuard {
    counter: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

pub async fn serve(
    daemon: Arc<Daemon>,
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let semaphore = Arc::new(Semaphore::new(
        daemon.cfg.limits.http1_max_connections.max(1) as usize,
    ));
    tracing::info!("http1 listening on {addr}");
    loop {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
        };
        let (stream, _remote) = match accepted {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("accept error: {e}");
                continue;
            }
        };
        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let peer = stream
            .peer_addr()
            .map(|a| a.ip())
            .unwrap_or_else(|_| "127.0.0.1".parse().unwrap());
        daemon.active_conns.fetch_add(1, Ordering::SeqCst);
        let guard = ConnGuard {
            counter: daemon.active_conns.clone(),
        };
        let daemon_c = daemon.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = guard;
            handle_connection(daemon_c, stream, peer).await;
        });
    }
    Ok(())
}

async fn handle_connection(
    daemon: Arc<Daemon>,
    stream: tokio::net::TcpStream,
    peer: std::net::IpAddr,
) {
    let io = TokioIo::new(stream);
    let header_timeout = Duration::from_secs(daemon.cfg.limits.header_timeout_secs);
    let daemon_svc = daemon.clone();
    let service = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
        let daemon = daemon_svc.clone();
        async move {
            let is_ws = is_ws_upgrade(req.headers());
            if is_ws {
                return Ok::<Response<StreamBody>, std::convert::Infallible>(
                    ws_passthrough(daemon, req, peer).await,
                );
            }
            let method = req.method().clone();
            let uri = req.uri().clone();
            let path_and_query = uri
                .path_and_query()
                .map(|p| p.as_str().to_string())
                .unwrap_or_else(|| "/".to_string());
            let authority = uri.authority().map(|a| a.as_str().to_string()).or_else(|| {
                req.headers()
                    .get(http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            });
            let headers = req.headers().clone();
            let body = StreamBody::from_any_body(req.into_body());
            let resp = core::handle(
                &daemon.core,
                CoreRequest {
                    method,
                    path_and_query,
                    authority,
                    headers,
                    body,
                    proto: "http1",
                    peer,
                },
            )
            .await;
            let mut response = Response::new(resp.body);
            *response.status_mut() = resp.status;
            *response.headers_mut() = resp.headers;
            Ok(response)
        }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(header_timeout)
        .serve_connection(io, service)
        .with_upgrades();
    match tokio::time::timeout(Duration::from_secs(3600), conn).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::debug!("http1 connection ended: {e}"),
        Err(_) => tracing::debug!("http1 connection idle cap reached"),
    }
}

fn is_ws_upgrade(headers: &HeaderMap) -> bool {
    let conn_up = headers
        .get("connection")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_lowercase().contains("upgrade"))
        .unwrap_or(false);
    let up_ws = headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    conn_up && up_ws
}

fn text_response(status: StatusCode, text: &str) -> Response<StreamBody> {
    let mut r = Response::new(StreamBody::from_bytes(bytes::Bytes::from(text.to_string())));
    *r.status_mut() = status;
    r.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

async fn ws_passthrough(
    daemon: Arc<Daemon>,
    mut req: http::Request<hyper::body::Incoming>,
    peer: std::net::IpAddr,
) -> Response<StreamBody> {
    let on_upgrade = req.extensions_mut().remove::<hyper::upgrade::OnUpgrade>();
    let Some(on_upgrade) = on_upgrade else {
        return text_response(StatusCode::BAD_REQUEST, "missing upgrade handle\n");
    };
    let headers = req.headers().clone();
    let uri = req.uri().clone();
    let host_header = uri
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();
    let route = match core::resolve_route(&daemon.core, &host_header) {
        Some(r) => r,
        None => return text_response(StatusCode::NOT_FOUND, "not found\n"),
    };
    let (upstream_base, upstream_authority, preserve_host) = match &route.kind {
        RouteKind::Proxy {
            upstream_base,
            authority,
            preserve_host,
        } => (upstream_base.clone(), authority.clone(), *preserve_host),
        _ => return text_response(StatusCode::NOT_FOUND, "not found\n"),
    };
    let path_and_query = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let cf_ip = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let client_ip = cf_ip.clone().unwrap_or_else(|| peer.to_string());

    // Forwarded headers: keep websocket handshake headers, strip other hop-by-hop and incoming XFF.
    let mut fwd = HeaderMap::new();
    for (k, v) in headers.iter() {
        let name = k.as_str().to_lowercase();
        let keep_ws = matches!(
            name.as_str(),
            "connection"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-protocol"
                | "sec-websocket-extensions"
        );
        if name == "host" || name.starts_with("x-forwarded-") {
            continue;
        }
        if !keep_ws
            && matches!(
                name.as_str(),
                "keep-alive"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "proxy-authorization"
                    | "proxy-authenticate"
            )
        {
            continue;
        }
        fwd.insert(k.clone(), v.clone());
    }
    if preserve_host {
        if let Ok(v) = HeaderValue::from_str(&host_header) {
            fwd.insert(http::header::HOST, v);
        }
    }
    if let Ok(v) = HeaderValue::from_str(&client_ip) {
        fwd.insert("x-forwarded-for", v);
    }
    if let Ok(v) = HeaderValue::from_str(&host_header) {
        fwd.insert("x-forwarded-host", v);
    }
    let fwd_proto = if cf_ip.is_some() { "https" } else { "http" };
    fwd.insert(
        "x-forwarded-proto",
        HeaderValue::from_str(fwd_proto).unwrap_or(HeaderValue::from_static("http")),
    );

    let tcp = match tokio::net::TcpStream::connect(upstream_authority.as_str()).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("ws upstream connect failed: {e}");
            return text_response(StatusCode::BAD_GATEWAY, "bad gateway\n");
        }
    };
    let (mut sender, conn) =
        match hyper::client::conn::http1::handshake::<_, StreamBody>(TokioIo::new(tcp)).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("ws upstream handshake failed: {e}");
                return text_response(StatusCode::BAD_GATEWAY, "bad gateway\n");
            }
        };
    let conn_fut = conn.with_upgrades();
    // Drive the client connection immediately: send_request below cannot make
    // progress until this future is polled (it resolves when upgraded/closed).
    tokio::spawn(async move {
        let _ = conn_fut.await;
    });
    let upstream_uri: http::Uri = match format!("{upstream_base}{path_and_query}").parse() {
        Ok(u) => u,
        Err(_) => return text_response(StatusCode::BAD_GATEWAY, "bad upstream uri\n"),
    };
    let mut fwd_req = http::Request::builder()
        .method(req.method().clone())
        .uri(upstream_uri)
        .body(StreamBody::empty())
        .expect("forwarded ws request");
    *fwd_req.headers_mut() = fwd;

    let mut resp = match sender.send_request(fwd_req).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("ws upstream request failed: {e}");
            return text_response(StatusCode::BAD_GATEWAY, "bad gateway\n");
        }
    };
    let client_on_upgrade = resp.extensions_mut().remove::<hyper::upgrade::OnUpgrade>();
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let status = resp.status();
        let mut h = HeaderMap::new();
        for (k, v) in resp.headers().iter() {
            let name = k.as_str().to_lowercase();
            if matches!(
                name.as_str(),
                "connection" | "keep-alive" | "te" | "trailer" | "transfer-encoding"
            ) {
                continue;
            }
            // append: 複数の Set-Cookie を保持する
            h.append(k.clone(), v.clone());
        }
        let mut r = Response::new(StreamBody::from_any_body(resp.into_body()));
        *r.status_mut() = status;
        *r.headers_mut() = h;
        return r;
    }
    let resp_headers = resp.headers().clone();
    tokio::spawn(async move {
        let server_up = on_upgrade.await;
        let client_up = match client_on_upgrade {
            Some(f) => Some(f.await),
            None => None,
        };
        match (server_up, client_up) {
            (Ok(s), Some(Ok(c))) => {
                let mut s_io = TokioIo::new(s);
                let mut c_io = TokioIo::new(c);
                match tokio::io::copy_bidirectional(&mut s_io, &mut c_io).await {
                    Ok((a, b)) => tracing::debug!("ws tunnel closed bytes {a}/{b}"),
                    Err(e) => tracing::debug!("ws tunnel ended: {e}"),
                }
            }
            (s, c) => tracing::debug!("ws upgrade failed server={s:?} client={c:?}"),
        }
    });
    let mut r = Response::new(StreamBody::empty());
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *r.headers_mut() = resp_headers;
    r
}
