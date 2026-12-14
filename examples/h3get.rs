//! Minimal HTTP/3 GET client for P0 spike verification (dev tool, not shipped).
//! Usage: h3get <connect_ip:port> <authority> <path>
//! Example: h3get 127.0.0.1:12903 app.example.com:12903 /
//! Accepts any certificate (self-signed dev cert only).

use bytes::{Buf, Bytes};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ED25519,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
        ]
    }
}

#[allow(deprecated)]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args: Vec<String> = std::env::args().collect();
    let connect: SocketAddr = args
        .get(1)
        .map(|s| s.as_str())
        .unwrap_or("127.0.0.1:12903")
        .parse()?;
    let authority = args
        .get(2)
        .map(|s| s.as_str())
        .unwrap_or("localhost:12903")
        .to_string();
    let path = args.get(3).map(|s| s.as_str()).unwrap_or("/").to_string();
    let count: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(1);

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    let mut client_config = client_config;
    client_config.alpn_protocols = vec![b"h3".to_vec()];
    let quinn_client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config)?,
    ));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(quinn_client_config);
    let conn = endpoint.connect(connect, "localhost")?.await?;
    let (mut driver, mut sender) = h3::client::builder()
        .build(h3_quinn::Connection::new(conn))
        .await?;
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let t_start = std::time::Instant::now();
    let mut last_body: Vec<u8> = Vec::new();
    for i in 0..count {
        let uri: http::Uri = format!("https://{authority}{path}").parse()?;
        let req = http::Request::builder().method("GET").uri(uri).body(())?;
        let mut stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes> =
            sender.send_request(req).await?;
        stream.finish().await?;
        let resp = stream.recv_response().await?;
        let mut body = Vec::new();
        loop {
            match stream.recv_data().await {
                Ok(Some(mut chunk)) => {
                    let len = chunk.remaining();
                    body.extend_from_slice(chunk.chunk());
                    chunk.advance(len);
                }
                Ok(None) => break,
                Err(e) => anyhow::bail!("recv_data error after {} bytes: {e:?}", body.len()),
            }
        }
        last_body = body;
        if i == 0 {
            println!("status: {:?}", resp.status());
            for (k, v) in resp.headers().iter() {
                println!("header: {}: {}", k.as_str(), v.to_str().unwrap_or("?"));
            }
        }
    }
    let secs = t_start.elapsed().as_secs_f64();
    println!(
        "requests: {count} secs: {secs:.3} rps: {:.1}",
        count as f64 / secs
    );
    println!("body-bytes: {}", last_body.len());
    println!("body:\n{}", String::from_utf8_lossy(&last_body));
    Ok(())
}
