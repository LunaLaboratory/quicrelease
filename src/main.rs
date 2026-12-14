mod audit;
mod config;
mod control;
mod core;
mod daemon;
mod error;
mod http3;
mod routing;
mod serve_http1;
mod store;

use clap::{Parser, Subcommand};
use config::{DaemonConfig, ReleaseSnapshot};
use core::OnceBody;
use daemon::Daemon;
use error::QrError;
use rand::RngCore as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "quicrelease", about = "QuicRelease daemon/CLI (P1)")]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create default config/token/layout under %LOCALAPPDATA%\\quicrelease
    Init,
    /// Run the daemon
    Serve,
    /// Stage a new release into the store (does not activate)
    Publish {
        site: String,
        #[arg(required_if_eq("proxy", "false"))]
        path: Option<PathBuf>,
        #[arg(long)]
        version: String,
        #[arg(long)]
        proxy: bool,
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long)]
        preserve_host: bool,
        #[arg(long)]
        spa_fallback: bool,
    },
    /// Activate a staged release via control API
    Activate { site: String, version: String },
    /// Roll back to the previous release (toggle)
    Rollback { site: String },
    /// List releases of a site
    List { site: String },
    /// Show daemon status via control API
    Status,
    /// Site management
    Site {
        #[command(subcommand)]
        cmd: SiteCmd,
    },
}

#[derive(Subcommand)]
enum SiteCmd {
    Add {
        site: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        kind: String,
    },
    Remove {
        site: String,
    },
}

fn default_base() -> PathBuf {
    if let Ok(v) = std::env::var("LOCALAPPDATA") {
        if !v.is_empty() {
            return PathBuf::from(v).join("quicrelease");
        }
    }
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join("AppData")
        .join("Local")
        .join("quicrelease")
}

fn resolve_config(cli_config: &Option<PathBuf>) -> PathBuf {
    if let Some(p) = cli_config {
        return p.clone();
    }
    if let Ok(v) = std::env::var("QUICRELEASE_CONFIG") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    default_base().join("quicrelease.toml")
}

fn load_config(path: &PathBuf) -> anyhow::Result<DaemonConfig> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        anyhow::anyhow!(
            "config not found at {} ({e}); run `quicrelease init` first",
            path.display()
        )
    })?;
    toml::from_str(&text).map_err(|e| anyhow::anyhow!("config parse failed: {e}"))
}

fn qr_exit(e: &QrError) -> i32 {
    match e.status().as_u16() {
        400 => 2,
        _ => 4,
    }
}

enum CtrlOutcome {
    Http(http::StatusCode, String),
    Transport(String),
}

async fn ctrl_request(
    cfg: &DaemonConfig,
    method: http::Method,
    path: &str,
    body_json: Option<serde_json::Value>,
) -> CtrlOutcome {
    let addr = match cfg.control_addr() {
        Ok(a) => a,
        Err(e) => return CtrlOutcome::Transport(e.to_string()),
    };
    let token = std::fs::read_to_string(&cfg.control_token_file)
        .unwrap_or_default()
        .trim()
        .to_string();
    let uri: http::Uri = match format!("http://{addr}{path}").parse() {
        Ok(u) => u,
        Err(e) => return CtrlOutcome::Transport(e.to_string()),
    };
    let mut client: hyper_util::client::legacy::Client<
        hyper_util::client::legacy::connect::HttpConnector,
        OnceBody,
    > = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http();
    let has_body = body_json.is_some();
    let payload = body_json
        .map(|v| serde_json::to_vec(&v).unwrap_or_default())
        .unwrap_or_default();
    let mut builder = http::Request::builder().method(method).uri(uri);
    if let Ok(v) = http::HeaderValue::from_str(&format!("Bearer {token}")) {
        builder = builder.header("authorization", v);
    }
    if has_body {
        builder = builder.header("content-type", "application/json");
    }
    let req = match builder.body(OnceBody::new(bytes::Bytes::from(payload))) {
        Ok(r) => r,
        Err(e) => return CtrlOutcome::Transport(e.to_string()),
    };
    let _ = &mut client;
    match client.request(req).await {
        Ok(resp) => {
            let status = resp.status();
            let text = core::collect_body(resp.into_body()).await;
            CtrlOutcome::Http(status, String::from_utf8_lossy(&text).to_string())
        }
        Err(e) => CtrlOutcome::Transport(e.to_string()),
    }
}

fn print_ctrl(outcome: CtrlOutcome) -> i32 {
    match outcome {
        CtrlOutcome::Http(status, body) => {
            println!("{body}");
            if status.is_success() {
                0
            } else {
                match status.as_u16() {
                    400 => 2,
                    _ => 4,
                }
            }
        }
        CtrlOutcome::Transport(e) => {
            eprintln!("error: cannot reach control API (daemon not running?): {e}");
            3
        }
    }
}

async fn run() -> i32 {
    let cli = Cli::parse();
    match cli.command {
        Cmd::Init => cmd_init(&resolve_config(&cli.config)),
        Cmd::Serve => match cmd_serve(resolve_config(&cli.config)).await {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("error: {e:#}");
                1
            }
        },
        Cmd::Publish {
            site,
            path,
            version,
            proxy,
            upstream,
            preserve_host,
            spa_fallback,
        } => {
            cmd_publish(
                resolve_config(&cli.config),
                &site,
                path,
                &version,
                proxy,
                upstream,
                preserve_host,
                spa_fallback,
            )
            .await
        }
        Cmd::Activate { site, version } => {
            cmd_activate(resolve_config(&cli.config), &site, &version).await
        }
        Cmd::Rollback { site } => cmd_rollback(resolve_config(&cli.config), &site).await,
        Cmd::List { site } => cmd_list(resolve_config(&cli.config), &site).await,
        Cmd::Status => cmd_status(resolve_config(&cli.config)).await,
        Cmd::Site { cmd } => match cmd {
            SiteCmd::Add { site, host, kind } => {
                cmd_site_add(resolve_config(&cli.config), &site, &host, &kind).await
            }
            SiteCmd::Remove { site } => cmd_site_remove(resolve_config(&cli.config), &site).await,
        },
    }
}

fn cmd_init(config_path: &PathBuf) -> i32 {
    let base = config_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(default_base);
    if config_path.exists() {
        println!("config already exists: {}", config_path.display());
        println!("data_dir token: {}", base.join("control.token").display());
        return 0;
    }
    if let Err(e) = std::fs::create_dir_all(&base) {
        eprintln!("error: cannot create {}: {e}", base.display());
        return 4;
    }
    let cfg = DaemonConfig::default_for_base(&base);
    let store = store::Store::new(cfg.data_dir.clone());
    if let Err(e) = store.init_layout() {
        eprintln!("error: layout init failed: {e}");
        return 4;
    }
    match toml::to_string(&cfg) {
        Ok(text) => {
            if let Err(e) = std::fs::write(config_path, text) {
                eprintln!("error: cannot write config: {e}");
                return 4;
            }
        }
        Err(e) => {
            eprintln!("error: config serialize failed: {e}");
            return 4;
        }
    }
    if !cfg.control_token_file.exists() {
        let mut buf = [0u8; 32];
        rand::rng().fill_bytes(&mut buf);
        let token = hex::encode(buf);
        if let Err(e) = std::fs::write(&cfg.control_token_file, format!("{token}\n")) {
            eprintln!("error: cannot write token file: {e}");
            return 4;
        }
    }
    println!("initialized:");
    println!("  config: {}", config_path.display());
    println!("  data_dir: {}", cfg.data_dir.display());
    println!("  token_file: {}", cfg.control_token_file.display());
    0
}

#[allow(clippy::too_many_arguments)]
async fn cmd_publish(
    config_path: PathBuf,
    site: &str,
    path: Option<PathBuf>,
    version: &str,
    proxy: bool,
    upstream: Option<String>,
    preserve_host: bool,
    spa_fallback: bool,
) -> i32 {
    let cfg = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            return 1;
        }
    };
    let st = store::Store::new(cfg.data_dir.clone());
    let snapshot = ReleaseSnapshot {
        spa_fallback,
        cache_control: None,
        upstream: upstream.clone(),
        preserve_host,
    };
    let result = if proxy {
        match st.publish_proxy(site, version, &snapshot, &cfg.own_ports()) {
            Ok(m) => Ok(m.version),
            Err(e) => Err(e),
        }
    } else {
        match path {
            Some(p) => match st
                .publish_static(site, version, &p, &snapshot, &cfg.limits)
                .await
            {
                Ok(m) => Ok(m.version),
                Err(e) => Err(e),
            },
            None => {
                eprintln!(
                    "error: publish requires a path for static sites (or --proxy --upstream)"
                );
                return 2;
            }
        }
    };
    match result {
        Ok(ver) => {
            audit::append_audit(
                &st.audit_path(),
                "publish",
                Some(site),
                Some(&ver),
                "ok",
                None,
            );
            println!("staged {site}@{ver} (run `activate` to publish)");
            0
        }
        Err(e) => {
            audit::append_audit(
                &st.audit_path(),
                "publish",
                Some(site),
                Some(version),
                "error",
                Some(&e.to_string()),
            );
            eprintln!("error: {e}");
            qr_exit(&e)
        }
    }
}

async fn cmd_activate(config_path: PathBuf, site: &str, version: &str) -> i32 {
    let cfg = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            return 1;
        }
    };
    print_ctrl(
        ctrl_request(
            &cfg,
            http::Method::POST,
            &format!("/control/v1/sites/{site}/activate"),
            Some(serde_json::json!({ "version": version })),
        )
        .await,
    )
}

async fn cmd_rollback(config_path: PathBuf, site: &str) -> i32 {
    let cfg = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            return 1;
        }
    };
    print_ctrl(
        ctrl_request(
            &cfg,
            http::Method::POST,
            &format!("/control/v1/sites/{site}/rollback"),
            Some(serde_json::json!({})),
        )
        .await,
    )
}

async fn cmd_list(config_path: PathBuf, site: &str) -> i32 {
    let cfg = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            return 1;
        }
    };
    print_ctrl(
        ctrl_request(
            &cfg,
            http::Method::GET,
            &format!("/control/v1/sites/{site}/releases"),
            None,
        )
        .await,
    )
}

async fn cmd_status(config_path: PathBuf) -> i32 {
    let cfg = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            return 1;
        }
    };
    print_ctrl(ctrl_request(&cfg, http::Method::GET, "/control/v1/status", None).await)
}

async fn cmd_site_add(config_path: PathBuf, site: &str, host: &str, kind: &str) -> i32 {
    let cfg = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            return 1;
        }
    };
    print_ctrl(
        ctrl_request(
            &cfg,
            http::Method::PUT,
            &format!("/control/v1/sites/{site}"),
            Some(serde_json::json!({ "host": host, "kind": kind })),
        )
        .await,
    )
}

async fn cmd_site_remove(config_path: PathBuf, site: &str) -> i32 {
    let cfg = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            return 1;
        }
    };
    print_ctrl(
        ctrl_request(
            &cfg,
            http::Method::DELETE,
            &format!("/control/v1/sites/{site}"),
            None,
        )
        .await,
    )
}

#[cfg(windows)]
async fn wait_break() {
    match tokio::signal::windows::ctrl_break() {
        Ok(mut s) => {
            s.recv().await;
        }
        Err(_) => std::future::pending::<()>().await,
    }
}

#[cfg(not(windows))]
async fn wait_break() {
    std::future::pending::<()>().await;
}

async fn cmd_serve(config_path: PathBuf) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let cfg = load_config(&config_path)?;
    cfg.validate()?;
    let daemon = Daemon::init(cfg).await?;
    let shutdown = Arc::new(AtomicBool::new(false));

    // Signal watcher: first signal starts graceful shutdown, second forces exit.
    {
        let shutdown_s = shutdown.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = wait_break() => {}
            }
            tracing::info!("shutdown signal received, draining");
            shutdown_s.store(true, Ordering::SeqCst);
            tokio::select! {
                _ = tokio::signal::ctrl_c() => { std::process::exit(2); }
                _ = wait_break() => { std::process::exit(2); }
            }
        });
    }

    // Control API (axum, graceful via shutdown flag future)
    let control_addr = daemon.cfg.control_addr()?;
    let control_listener = tokio::net::TcpListener::bind(control_addr).await?;
    let shutdown_flag = shutdown.clone();
    let daemon_for_control = daemon.clone();
    let control_task = tokio::spawn(async move {
        let flag = shutdown_flag.clone();
        let fut = axum::serve(control_listener, control::router(daemon_for_control))
            .with_graceful_shutdown(async move {
                loop {
                    if flag.load(Ordering::SeqCst) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
        if let Err(e) = fut.await {
            tracing::warn!("control server ended with error: {e}");
        }
    });

    // HTTP/3 (optional)
    let h3_task = match daemon.cfg.http3_addr()? {
        Some(addr) => {
            let d = daemon.clone();
            let sd = shutdown.clone();
            Some(tokio::spawn(async move {
                if let Err(e) = http3::serve(d, addr, sd).await {
                    tracing::warn!("http3 serve ended: {e}");
                }
            }))
        }
        None => None,
    };

    let http1_addr = daemon.cfg.http1_addr()?;
    let _ = serve_http1::serve(daemon.clone(), http1_addr, shutdown.clone()).await;

    // Drain active HTTP/1 connections (FR-9, up to 10s)
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while daemon.active_conns.load(Ordering::SeqCst) > 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), control_task).await;
    if let Some(t) = h3_task {
        let _ = tokio::time::timeout(Duration::from_secs(6), t).await;
    }
    tracing::info!("shutdown complete");
    Ok(())
}

#[tokio::main]
async fn main() {
    let code = run().await;
    std::process::exit(code);
}
