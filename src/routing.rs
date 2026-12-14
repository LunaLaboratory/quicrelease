use crate::config::{DaemonConfig, SiteKindTag};
use crate::core::normalize_host;
use crate::store::Store;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum RouteKind {
    Static {
        root: PathBuf,
        spa_fallback: bool,
        cache_control: Option<String>,
    },
    Proxy {
        upstream_base: String,
        authority: String,
        preserve_host: bool,
    },
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Route {
    pub site: String,
    pub host: String,
    pub kind: RouteKind,
    pub version: String,
}

#[derive(Debug, Default)]
pub struct RoutingTable {
    pub by_host: HashMap<String, Arc<Route>>,
    pub by_site: HashMap<String, Arc<Route>>,
    pub catch_all_site: Option<String>,
}

impl RoutingTable {
    pub fn resolve(&self, host_normalized: &str) -> Option<Arc<Route>> {
        if let Some(r) = self.by_host.get(host_normalized) {
            return Some(r.clone());
        }
        match &self.catch_all_site {
            Some(site) => self.by_site.get(site).cloned(),
            None => None,
        }
    }
}

pub async fn build_table(store: &Store, cfg: &DaemonConfig) -> (RoutingTable, Vec<String>) {
    let mut table = RoutingTable::default();
    let mut warnings: Vec<String> = Vec::new();
    let own_ports = cfg.own_ports();
    for site in store.list_site_names() {
        let mf = match store.load_site_manifest(&site) {
            Ok(m) => m,
            Err(_) => continue, // disabled or unreadable: not routed
        };
        let current = match store.load_current(&site) {
            Ok(c) => c,
            Err(e) => {
                warnings.push(format!("{site}: current.json invalid: {e}"));
                continue;
            }
        };
        let Some(current) = current else { continue };
        let (manifest, snapshot) = match store.load_release(&site, &current.current) {
            Ok(v) => v,
            Err(e) => {
                warnings.push(format!("{site}: active release unloadable: {e}"));
                continue;
            }
        };
        if cfg.release.verify_on_startup {
            if let Err(e) = store
                .verify_release(
                    &site,
                    &current.current,
                    &manifest,
                    &snapshot,
                    mf.kind,
                    &own_ports,
                )
                .await
            {
                warnings.push(format!("{site}: startup verify failed: {e}"));
                continue;
            }
        }
        let host = normalize_host(&mf.host);
        let kind = match mf.kind {
            SiteKindTag::Static => RouteKind::Static {
                root: store.release_dir(&site, &current.current).join("files"),
                spa_fallback: snapshot.spa_fallback,
                cache_control: snapshot.cache_control.clone(),
            },
            SiteKindTag::Proxy => {
                let upstream_raw = snapshot.upstream.clone().unwrap_or_default();
                match crate::config::validate_upstream(&upstream_raw, &own_ports) {
                    Ok(base) => {
                        let authority = base
                            .trim_start_matches("http://")
                            .split('/')
                            .next()
                            .unwrap_or("")
                            .to_string();
                        RouteKind::Proxy {
                            upstream_base: base,
                            authority,
                            preserve_host: snapshot.preserve_host,
                        }
                    }
                    Err(e) => {
                        warnings.push(format!("{site}: upstream invalid: {e}"));
                        continue;
                    }
                }
            }
        };
        let route = Arc::new(Route {
            site: site.clone(),
            host: host.clone(),
            kind,
            version: current.current.clone(),
        });
        table.by_host.insert(host, route.clone());
        table.by_site.insert(site, route);
    }
    let catch = cfg.routing.catch_all_host.trim();
    if !catch.is_empty() {
        let ch = normalize_host(catch);
        match table.by_host.get(&ch) {
            Some(r) => table.catch_all_site = Some(r.site.clone()),
            None => warnings.push(format!("catch_all_host {ch} has no routed site")),
        }
    }
    (table, warnings)
}
