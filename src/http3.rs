use crate::core::{self, CoreRequest, StreamBody};
use crate::daemon::Daemon;
use bytes::Bytes;
use http::HeaderMap;
use http_body::Body as _;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn dev_cert_pem() -> anyhow::Result<(String, String)> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    Ok((cert.cert.pem(), cert.key_pair.serialize_pem()))
}

#[allow(deprecated)]
pub async fn serve(
    daemon: Arc<Daemon>,
    bind: SocketAddr,
    shutdown: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let cfg = &daemon.cfg;
    let (cert_pem, key_pem) = if !cfg.tls.cert_file.is_empty() && !cfg.tls.key_file.is_empty() {
        (
            std::fs::read_to_string(&cfg.tls.cert_file)?,
            std::fs::read_to_string(&cfg.tls.key_file)?,
        )
    } else {
        dev_cert_pem()?
    };
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("private key parse: {e}"))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    server_config.alpn_protocols = vec![b"h3".to_vec()];
    server_config.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_config)?;
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from(
        cfg.http3.max_concurrent_bidi_streams.max(1),
    ));
    transport.max_concurrent_uni_streams(quinn::VarInt::from(16u32));
    transport.max_idle_timeout(
        quinn::IdleTimeout::try_from(Duration::from_secs(cfg.http3.max_idle_timeout_secs.max(1)))
            .ok(),
    );
    let mut quinn_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    quinn_config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(quinn_config, bind)?;
    tracing::info!("http3 listening on {bind}");

    loop {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let incoming = tokio::select! {
            v = endpoint.accept() => v,
            _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
        };
        let Some(incoming) = incoming else { continue };
        let daemon_c = daemon.clone();
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    let peer = conn.remote_address().ip();
                    let mut builder = h3::server::builder();
                    builder.max_field_section_size(cfg_shared_field_size(&daemon_c));
                    builder.send_grease(daemon_c.cfg.http3.send_grease);
                    builder.enable_extended_connect(daemon_c.cfg.http3.enable_extended_connect);
                    match builder.build(h3_quinn::Connection::new(conn)).await {
                        Ok(mut h3conn) => loop {
                            match h3conn.accept().await {
                                Ok(Some(resolver)) => {
                                    let daemon_s = daemon_c.clone();
                                    tokio::spawn(async move {
                                        match resolver.resolve_request().await {
                                            Ok((req, mut stream)) => {
                                                if let Err(e) =
                                                    handle_stream(daemon_s, req, &mut stream, peer)
                                                        .await
                                                {
                                                    tracing::debug!("h3 stream error: {e}");
                                                }
                                            }
                                            Err(e) => {
                                                tracing::debug!("h3 resolve_request error: {e}")
                                            }
                                        }
                                    });
                                }
                                Ok(None) => break,
                                Err(e) => {
                                    tracing::debug!("h3 accept ended: {e}");
                                    break;
                                }
                            }
                        },
                        Err(e) => tracing::debug!("h3 connection setup error: {e}"),
                    }
                }
                Err(e) => tracing::debug!("quinn connect error: {e}"),
            }
        });
    }
    endpoint.close(0u32.into(), b"shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(5), endpoint.wait_idle()).await;
    Ok(())
}

fn cfg_shared_field_size(daemon: &Daemon) -> u64 {
    daemon.cfg.http3.max_field_section_size
}

async fn handle_stream<S>(
    daemon: Arc<Daemon>,
    req: http::Request<S>,
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    peer: std::net::IpAddr,
) -> anyhow::Result<()> {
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
    let headers: HeaderMap = req.headers().clone();
    drop(req);

    // WebSocket over HTTP/3 is out of scope (FR-2.7): answer 404.
    if headers.contains_key("upgrade") || method == http::Method::CONNECT {
        let mut resp = http::Response::new(());
        *resp.status_mut() = http::StatusCode::NOT_FOUND;
        stream.send_response(resp).await?;
        stream.finish().await?;
        return Ok(());
    }

    // Collect request body for h3 (proxy streaming over h3 is a documented P1 simplification;
    // HTTP/1.1 proxy path streams fully).
    let mut body = Bytes::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        use bytes::Buf as _;
        let mut v = body.to_vec();
        v.extend_from_slice(chunk.chunk());
        let rem = chunk.remaining();
        chunk.advance(rem);
        body = Bytes::from(v);
    }

    let resp = core::handle(
        &daemon.core,
        CoreRequest {
            method: method.clone(),
            path_and_query,
            authority,
            headers,
            body: StreamBody::from_bytes(body),
            proto: "h3",
            peer,
        },
    )
    .await;

    let mut response = http::Response::new(());
    *response.status_mut() = resp.status;
    *response.headers_mut() = resp.headers.clone();
    stream.send_response(response).await?;
    if method != http::Method::HEAD {
        let mut b = resp.body;
        loop {
            let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut b).poll_frame(cx)).await;
            match frame {
                Some(Ok(f)) => {
                    if let Ok(data) = f.into_data() {
                        if !data.is_empty() {
                            stream.send_data(data).await?;
                        }
                    }
                }
                Some(Err(_)) => break,
                None => break,
            }
        }
    }
    stream.finish().await?;
    Ok(())
}
