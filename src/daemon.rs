use crate::audit;
use crate::config::{validate_name, DaemonConfig, SiteKindTag, SiteManifest};
use crate::core::{CoreCtx, HttpClient};
use crate::error::{QrError, QrResult};
use crate::routing::{self, RoutingTable};
use crate::store::Store;
use arc_swap::ArcSwap;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

pub struct TokenCache {
    modified: Option<std::time::SystemTime>,
    value: String,
}

pub struct Daemon {
    pub cfg: DaemonConfig,
    pub store: Store,
    pub routing: Arc<ArcSwap<RoutingTable>>,
    pub core: CoreCtx,
    pub op_lock: Mutex<()>,
    pub own_ports: Vec<u16>,
    pub active_conns: Arc<AtomicUsize>,
    token_cache: Mutex<Option<TokenCache>>,
}

impl Daemon {
    pub async fn init(cfg: DaemonConfig) -> anyhow::Result<Arc<Self>> {
        cfg.validate()?;
        let store = Store::new(cfg.data_dir.clone());
        store.init_layout()?;
        store.acquire_daemon_lock()?;
        store.cleanup_startup();
        Self::audit_tail_repair(&store.audit_path());
        let (table, warnings) = routing::build_table(&store, &cfg).await;
        for w in &warnings {
            tracing::warn!("startup mismatch: {w}");
            audit::append_audit(
                &store.audit_path(),
                "startup_mismatch",
                None,
                None,
                "error",
                Some(w),
            );
        }
        let routing = Arc::new(ArcSwap::from_pointee(table));
        let mut connector = hyper_util::client::legacy::connect::HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(cfg.proxy.connect_timeout_secs)));
        let client: HttpClient =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build(connector);
        let http3_port = cfg.http3_addr()?.map(|a| a.port()).unwrap_or(12903);
        let core = CoreCtx {
            table: routing.clone(),
            client,
            alt_svc: cfg.listen.alt_svc,
            http3_port,
            first_byte_timeout: Duration::from_secs(cfg.proxy.first_byte_timeout_secs),
        };
        let own_ports = cfg.own_ports();
        Ok(Arc::new(Self {
            cfg,
            store,
            routing,
            core,
            op_lock: Mutex::new(()),
            own_ports,
            active_conns: Arc::new(AtomicUsize::new(0)),
            token_cache: Mutex::new(None),
        }))
    }

    fn audit_tail_repair(path: &Path) {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => return,
        };
        let last = text.lines().last();
        let needs_repair = match last {
            None => false,
            Some(l) if l.trim().is_empty() => false,
            Some(l) => serde_json::from_str::<serde_json::Value>(l).is_err(),
        };
        if needs_repair {
            use std::io::Write as _;
            if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(path) {
                let _ = f.write_all(b"\n");
            }
            audit::append_audit(
                path,
                "startup_audit_tail",
                None,
                None,
                "warn",
                Some("repaired-newline"),
            );
            tracing::warn!("audit tail was incomplete; terminated line");
        }
    }

    pub fn audit(
        &self,
        op: &str,
        site: Option<&str>,
        version: Option<&str>,
        result: &str,
        detail: Option<&str>,
    ) {
        audit::append_audit(&self.store.audit_path(), op, site, version, result, detail);
    }

    pub async fn current_token(&self) -> String {
        let path = &self.cfg.control_token_file;
        let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        let mut cache = self.token_cache.lock().await;
        let fresh = match (&*cache, modified) {
            (Some(c), Some(m)) if Some(m) == c.modified => Some(c.value.clone()),
            _ => None,
        };
        if let Some(v) = fresh {
            return v;
        }
        let value = std::fs::read_to_string(path)
            .unwrap_or_default()
            .trim()
            .to_string();
        *cache = Some(TokenCache {
            modified,
            value: value.clone(),
        });
        value
    }

    async fn rebuild(&self) {
        let (table, warnings) = routing::build_table(&self.store, &self.cfg).await;
        for w in &warnings {
            tracing::warn!("rebuild mismatch: {w}");
            self.audit("rebuild_warning", None, None, "error", Some(w));
        }
        self.routing.store(Arc::new(table));
    }

    pub async fn activate(
        &self,
        site: &str,
        version: &str,
    ) -> QrResult<crate::config::CurrentState> {
        validate_name(site)?;
        validate_name(version)?;
        let _guard = self.op_lock.lock().await;
        let mf = self.store.load_site_manifest(site)?;
        let (manifest, snapshot) = self.store.load_release(site, version)?;
        self.store
            .verify_release(
                site,
                version,
                &manifest,
                &snapshot,
                mf.kind,
                &self.own_ports,
            )
            .await?;
        let old = self.store.load_current(site)?;
        let previous = match &old {
            Some(o) if o.current == version => o.previous.clone(),
            Some(o) => Some(o.current.clone()),
            None => None,
        };
        let state = crate::config::CurrentState {
            site: site.to_string(),
            current: version.to_string(),
            previous,
            updated_at: audit::now_rfc3339(),
        };
        self.store.save_current(&state)?;
        self.rebuild().await;
        self.audit("activate", Some(site), Some(version), "ok", None);
        self.run_gc_locked(site, &state).await;
        Ok(state)
    }

    pub async fn rollback(&self, site: &str) -> QrResult<crate::config::CurrentState> {
        validate_name(site)?;
        let _guard = self.op_lock.lock().await;
        let old = self
            .store
            .load_current(site)?
            .ok_or_else(|| QrError::UnknownSite(site.to_string()))?;
        let prev = old
            .previous
            .clone()
            .ok_or_else(|| QrError::NoPreviousRelease(site.to_string()))?;
        let state = crate::config::CurrentState {
            site: site.to_string(),
            current: prev.clone(),
            previous: Some(old.current.clone()),
            updated_at: audit::now_rfc3339(),
        };
        self.store.save_current(&state)?;
        self.rebuild().await;
        self.audit("rollback", Some(site), Some(&prev), "ok", None);
        Ok(state)
    }

    async fn run_gc_locked(&self, site: &str, state: &crate::config::CurrentState) {
        let mut keep: Vec<String> = vec![state.current.clone()];
        if let Some(p) = &state.previous {
            keep.push(p.clone());
        }
        let results = self.store.gc(site, self.cfg.release.retain, &keep);
        for (ver, res) in results {
            match res {
                Ok(()) => self.audit("gc", Some(site), Some(&ver), "ok", None),
                Err(e) => self.audit("gc_failed", Some(site), Some(&ver), "error", Some(&e)),
            }
        }
    }

    pub async fn register_site(
        &self,
        site: &str,
        host: &str,
        kind: SiteKindTag,
    ) -> QrResult<SiteManifest> {
        validate_name(site)?;
        let host_norm = crate::core::normalize_host(host);
        if host_norm.is_empty() {
            return Err(QrError::InvalidHost(host.to_string()));
        }
        let _guard = self.op_lock.lock().await;
        if self.store.host_conflict(&host_norm, Some(site)) {
            return Err(QrError::HostConflict(host_norm));
        }
        let mf = SiteManifest {
            host: host_norm.clone(),
            kind,
        };
        self.store.save_site_manifest(site, &mf)?;
        self.rebuild().await;
        self.audit("site_register", Some(site), None, "ok", Some(&host_norm));
        Ok(mf)
    }

    pub async fn remove_site(&self, site: &str) -> QrResult<()> {
        validate_name(site)?;
        let _guard = self.op_lock.lock().await;
        self.store.disable_site(site)?;
        self.rebuild().await;
        self.audit("site_remove", Some(site), None, "ok", None);
        Ok(())
    }
}
