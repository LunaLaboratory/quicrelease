use crate::audit::now_rfc3339;
use crate::config::{
    validate_name, validate_upstream, CurrentState, FileEntry, LimitsCfg, ReleaseManifest,
    ReleaseSnapshot, SiteKindTag, SiteManifest,
};
use crate::error::{QrError, QrResult};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub struct Store {
    pub data_dir: PathBuf,
}

pub struct PublishLock {
    path: PathBuf,
}

impl Drop for PublishLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub version: String,
    pub complete: bool,
    pub modified: SystemTime,
}

fn atomic_write(path: &Path, bytes: &[u8]) -> QrResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn pid_alive(pid: u32) -> bool {
    let out = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
        .output();
    match out {
        Ok(o) => {
            let s = String::from_utf8_lossy(&o.stdout);
            s.contains(&pid.to_string())
        }
        Err(_) => false,
    }
}

// Windows-only target: clearing the readonly attribute before delete is intended.
#[allow(clippy::permissions_set_readonly_false)]
fn remove_tree(path: &Path) -> std::io::Result<()> {
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let p = entry.path();
            if p.is_dir() && !entry.file_type()?.is_symlink() {
                remove_tree(&p)?;
            } else {
                let mut perms = std::fs::metadata(&p)?.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = std::fs::set_permissions(&p, perms);
                }
                std::fs::remove_file(&p)?;
            }
        }
        std::fs::remove_dir(path)
    } else {
        let mut perms = std::fs::metadata(path)?.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
        std::fs::remove_file(path)
    }
}

async fn hash_file(path: &Path) -> QrResult<(String, u64)> {
    use tokio::io::AsyncReadExt;
    let mut f = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 65536];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn check_file_name(name: &str) -> QrResult<()> {
    let bad = || QrError::IntegrityMismatch(format!("invalid file name: {name}"));
    if name.is_empty() || name.ends_with('.') || name.ends_with(' ') {
        return Err(bad());
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        return Err(bad());
    }
    Ok(())
}

impl Store {
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }

    pub fn sites_dir(&self) -> PathBuf {
        self.data_dir.join("sites")
    }
    pub fn trash_dir(&self) -> PathBuf {
        self.data_dir.join(".trash")
    }
    pub fn site_dir(&self, site: &str) -> PathBuf {
        self.sites_dir().join(site)
    }
    pub fn releases_dir(&self, site: &str) -> PathBuf {
        self.site_dir(site).join("releases")
    }
    pub fn release_dir(&self, site: &str, version: &str) -> PathBuf {
        self.releases_dir(site).join(version)
    }
    pub fn audit_path(&self) -> PathBuf {
        self.data_dir.join("logs").join("releases.jsonl")
    }

    pub fn init_layout(&self) -> QrResult<()> {
        std::fs::create_dir_all(self.sites_dir())?;
        std::fs::create_dir_all(self.trash_dir())?;
        Ok(())
    }

    pub fn acquire_daemon_lock(&self) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        let lock = self.data_dir.join("daemon.lock");
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
        {
            Ok(mut f) => {
                use std::io::Write as _;
                let _ = writeln!(f, "{}", std::process::id());
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let content = std::fs::read_to_string(&lock).unwrap_or_default();
                let pid: u32 = content.trim().parse().unwrap_or(0);
                if pid != 0 && pid_alive(pid) {
                    anyhow::bail!("another daemon instance is running (pid {pid})");
                }
                tracing::warn!("taking over stale daemon.lock (pid {pid})");
                let _ = std::fs::remove_file(&lock);
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&lock)?;
                use std::io::Write as _;
                let _ = writeln!(f, "{}", std::process::id());
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Startup cleanup (FR-4.6): staging dirs, tmp files, trash retry.
    pub fn cleanup_startup(&self) {
        // trash retry: delete everything under .trash
        if let Ok(sites) = std::fs::read_dir(self.trash_dir()) {
            for site_entry in sites.flatten() {
                let sp = site_entry.path();
                if let Ok(vers) = std::fs::read_dir(&sp) {
                    for v in vers.flatten() {
                        let _ = remove_tree(&v.path());
                    }
                }
                if sp.is_dir() {
                    let _ = std::fs::remove_dir(&sp);
                }
            }
        }
        if let Ok(sites) = std::fs::read_dir(self.sites_dir()) {
            for site_entry in sites.flatten() {
                let sp = site_entry.path();
                if let Ok(entries) = std::fs::read_dir(&sp) {
                    for e in entries.flatten() {
                        let name = e.file_name().to_string_lossy().to_string();
                        if name.starts_with(".staging-") {
                            let _ = remove_tree(&e.path());
                        } else if name.contains(".tmp-") && e.path().is_file() {
                            let _ = std::fs::remove_file(e.path());
                        }
                    }
                }
            }
        }
    }

    pub fn list_site_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(self.sites_dir()) {
            for e in entries.flatten() {
                if e.path().is_dir() {
                    if let Some(name) = e.file_name().to_str() {
                        out.push(name.to_string());
                    }
                }
            }
        }
        out.sort();
        out
    }

    pub fn load_site_manifest(&self, site: &str) -> QrResult<SiteManifest> {
        let path = self.site_dir(site).join("manifest.toml");
        let text =
            std::fs::read_to_string(&path).map_err(|_| QrError::UnknownSite(site.to_string()))?;
        toml::from_str(&text)
            .map_err(|e| QrError::IntegrityMismatch(format!("site manifest {site}: {e}")))
    }

    pub fn save_site_manifest(&self, site: &str, mf: &SiteManifest) -> QrResult<()> {
        validate_name(site)?;
        std::fs::create_dir_all(self.releases_dir(site))?;
        // if previously disabled, clear the disabled marker
        let disabled = self.site_dir(site).join("manifest.toml.disabled");
        if disabled.exists() {
            let _ = std::fs::remove_file(&disabled);
        }
        let text = toml::to_string(mf).map_err(|e| QrError::IntegrityMismatch(e.to_string()))?;
        atomic_write(&self.site_dir(site).join("manifest.toml"), text.as_bytes())
    }

    pub fn disable_site(&self, site: &str) -> QrResult<()> {
        validate_name(site)?;
        let mf_path = self.site_dir(site).join("manifest.toml");
        if !mf_path.exists() {
            return Err(QrError::UnknownSite(site.to_string()));
        }
        std::fs::rename(&mf_path, self.site_dir(site).join("manifest.toml.disabled"))?;
        Ok(())
    }

    pub fn host_conflict(&self, host: &str, exclude_site: Option<&str>) -> bool {
        for name in self.list_site_names() {
            if Some(name.as_str()) == exclude_site {
                continue;
            }
            if let Ok(mf) = self.load_site_manifest(&name) {
                if mf.host.eq_ignore_ascii_case(host) {
                    return true;
                }
            }
        }
        false
    }

    pub fn load_current(&self, site: &str) -> QrResult<Option<CurrentState>> {
        let path = self.site_dir(site).join("current.json");
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| QrError::IntegrityMismatch(format!("current.json unreadable: {e}")))?;
        let state: CurrentState = serde_json::from_str(&text)
            .map_err(|e| QrError::IntegrityMismatch(format!("current.json invalid: {e}")))?;
        Ok(Some(state))
    }

    pub fn save_current(&self, state: &CurrentState) -> QrResult<()> {
        let text = serde_json::to_string_pretty(state)
            .map_err(|e| QrError::IntegrityMismatch(e.to_string()))?;
        atomic_write(
            &self.site_dir(&state.site).join("current.json"),
            text.as_bytes(),
        )
    }

    fn acquire_publish_lock(&self, site: &str, version: &str) -> QrResult<PublishLock> {
        validate_name(site)?;
        validate_name(version)?;
        std::fs::create_dir_all(self.releases_dir(site))?;
        let path = self.releases_dir(site).join(format!(".lock-{version}"));
        let try_create = |p: &Path| -> std::io::Result<std::fs::File> {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(p)
        };
        match try_create(&path) {
            Ok(mut f) => {
                use std::io::Write as _;
                let _ = writeln!(f, "{} {}", std::process::id(), now_rfc3339());
                Ok(PublishLock { path })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = std::fs::metadata(&path).ok();
                let stale = meta
                    .and_then(|m| m.modified().ok())
                    .map(|t| {
                        t.elapsed()
                            .map(|d| d > Duration::from_secs(3600))
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                if stale {
                    let _ = std::fs::remove_file(&path);
                    let mut f = try_create(&path).map_err(|_| QrError::Conflict)?;
                    use std::io::Write as _;
                    let _ = writeln!(f, "{} {}", std::process::id(), now_rfc3339());
                    return Ok(PublishLock { path });
                }
                Err(QrError::Conflict)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn staging_dir(&self, site: &str, version: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        self.site_dir(site)
            .join(format!(".staging-{version}-{}-{nanos}", std::process::id()))
    }

    pub async fn publish_static(
        &self,
        site: &str,
        version: &str,
        src_dir: &Path,
        snapshot: &ReleaseSnapshot,
        limits: &LimitsCfg,
    ) -> QrResult<ReleaseManifest> {
        validate_name(site)?;
        validate_name(version)?;
        let mf = self.load_site_manifest(site)?;
        if mf.kind != SiteKindTag::Static {
            return Err(QrError::IntegrityMismatch(format!(
                "site {site} is not static"
            )));
        }
        let _lock = self.acquire_publish_lock(site, version)?;
        let target = self.release_dir(site, version);
        if target.exists() {
            return Err(QrError::VersionExists {
                site: site.to_string(),
                version: version.to_string(),
            });
        }
        let staging = self.staging_dir(site, version);
        let files_dir = staging.join("files");
        std::fs::create_dir_all(&files_dir)?;
        let result = self.copy_tree(src_dir, src_dir, &files_dir, limits).await;
        let entries = match result {
            Ok(e) => e,
            Err(err) => {
                let _ = remove_tree(&staging);
                return Err(err);
            }
        };
        let manifest = ReleaseManifest {
            site: site.to_string(),
            version: version.to_string(),
            created_at: now_rfc3339(),
            files: entries,
        };
        // snapshot first, manifest LAST (completion protocol FR-4.1.2)
        let snap_text =
            toml::to_string(snapshot).map_err(|e| QrError::IntegrityMismatch(e.to_string()))?;
        atomic_write(&staging.join("release.toml"), snap_text.as_bytes())?;
        let mf_text =
            toml::to_string(&manifest).map_err(|e| QrError::IntegrityMismatch(e.to_string()))?;
        atomic_write(&staging.join("manifest.toml"), mf_text.as_bytes())?;
        if target.exists() {
            let _ = remove_tree(&staging);
            return Err(QrError::VersionExists {
                site: site.to_string(),
                version: version.to_string(),
            });
        }
        if let Err(e) = tokio::fs::rename(&staging, &target).await {
            let _ = remove_tree(&staging);
            return Err(e.into());
        }
        Ok(manifest)
    }

    async fn copy_tree(
        &self,
        base: &Path,
        dir: &Path,
        dest_base: &Path,
        limits: &LimitsCfg,
    ) -> QrResult<Vec<FileEntry>> {
        let mut out: Vec<FileEntry> = Vec::new();
        let mut total: u64 = 0;
        let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
        while let Some(cur) = stack.pop() {
            let mut rd = tokio::fs::read_dir(&cur).await?;
            let mut entries: Vec<_> = Vec::new();
            while let Some(e) = rd.next_entry().await? {
                entries.push(e);
            }
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let name = entry.file_name().to_string_lossy().to_string();
                check_file_name(&name)?;
                let meta = tokio::fs::symlink_metadata(entry.path()).await?;
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return Err(QrError::IntegrityMismatch(format!(
                        "symlink not allowed: {}",
                        entry.path().display()
                    )));
                }
                if ft.is_dir() {
                    stack.push(entry.path());
                } else if ft.is_file() {
                    let rel = entry
                        .path()
                        .strip_prefix(base)
                        .map_err(|_| QrError::IntegrityMismatch("copy origin".into()))?
                        .to_path_buf();
                    let rel_posix = rel.to_string_lossy().replace('\\', "/");
                    let dest = dest_base.join(&rel);
                    if let Some(parent) = dest.parent() {
                        tokio::fs::create_dir_all(parent).await?;
                    }
                    let copied = tokio::fs::copy(entry.path(), &dest).await?;
                    total += copied;
                    if total > limits.publish_max_total_bytes {
                        return Err(QrError::IntegrityMismatch(
                            "publish size limit exceeded".into(),
                        ));
                    }
                    if out.len() as u64 + 1 > limits.publish_max_files {
                        return Err(QrError::IntegrityMismatch(
                            "publish file count limit exceeded".into(),
                        ));
                    }
                    let (sha, size) = hash_file(&dest).await?;
                    out.push(FileEntry {
                        path: rel_posix,
                        sha256: sha,
                        size,
                    });
                }
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    pub fn publish_proxy(
        &self,
        site: &str,
        version: &str,
        snapshot: &ReleaseSnapshot,
        own_ports: &[u16],
    ) -> QrResult<ReleaseManifest> {
        validate_name(site)?;
        validate_name(version)?;
        let mf = self.load_site_manifest(site)?;
        if mf.kind != SiteKindTag::Proxy {
            return Err(QrError::IntegrityMismatch(format!(
                "site {site} is not proxy"
            )));
        }
        let upstream = snapshot
            .upstream
            .as_deref()
            .ok_or_else(|| QrError::UpstreamNotLoopback("missing upstream".into()))?;
        let normalized = validate_upstream(upstream, own_ports)?;
        let mut snap = snapshot.clone();
        snap.upstream = Some(normalized);
        let _lock = self.acquire_publish_lock(site, version)?;
        let target = self.release_dir(site, version);
        if target.exists() {
            return Err(QrError::VersionExists {
                site: site.to_string(),
                version: version.to_string(),
            });
        }
        let staging = self.staging_dir(site, version);
        std::fs::create_dir_all(&staging)?;
        let manifest = ReleaseManifest {
            site: site.to_string(),
            version: version.to_string(),
            created_at: now_rfc3339(),
            files: Vec::new(),
        };
        let snap_text =
            toml::to_string(&snap).map_err(|e| QrError::IntegrityMismatch(e.to_string()))?;
        atomic_write(&staging.join("release.toml"), snap_text.as_bytes())?;
        let mf_text =
            toml::to_string(&manifest).map_err(|e| QrError::IntegrityMismatch(e.to_string()))?;
        atomic_write(&staging.join("manifest.toml"), mf_text.as_bytes())?;
        if target.exists() {
            let _ = remove_tree(&staging);
            return Err(QrError::VersionExists {
                site: site.to_string(),
                version: version.to_string(),
            });
        }
        std::fs::rename(&staging, &target)?;
        Ok(manifest)
    }

    pub fn load_release(
        &self,
        site: &str,
        version: &str,
    ) -> QrResult<(ReleaseManifest, ReleaseSnapshot)> {
        let dir = self.release_dir(site, version);
        let mf_text = std::fs::read_to_string(dir.join("manifest.toml")).map_err(|_| {
            QrError::UnknownVersion {
                site: site.to_string(),
                version: version.to_string(),
            }
        })?;
        let manifest: ReleaseManifest = toml::from_str(&mf_text)
            .map_err(|e| QrError::IntegrityMismatch(format!("release manifest: {e}")))?;
        let snap_path = dir.join("release.toml");
        let snapshot: ReleaseSnapshot = if snap_path.exists() {
            let st = std::fs::read_to_string(&snap_path)
                .map_err(|e| QrError::IntegrityMismatch(format!("snapshot unreadable: {e}")))?;
            toml::from_str(&st)
                .map_err(|e| QrError::IntegrityMismatch(format!("snapshot invalid: {e}")))?
        } else {
            ReleaseSnapshot::default()
        };
        Ok((manifest, snapshot))
    }

    pub async fn verify_release(
        &self,
        site: &str,
        version: &str,
        manifest: &ReleaseManifest,
        snapshot: &ReleaseSnapshot,
        site_kind: SiteKindTag,
        own_ports: &[u16],
    ) -> QrResult<()> {
        match site_kind {
            SiteKindTag::Static => {
                let base = self.release_dir(site, version).join("files");
                for f in &manifest.files {
                    let p = base.join(&f.path);
                    let (sha, size) = hash_file(&p).await.map_err(|_| {
                        QrError::IntegrityMismatch(format!("missing file in release: {}", f.path))
                    })?;
                    if sha != f.sha256 || size != f.size {
                        return Err(QrError::HashMismatch(f.path.clone()));
                    }
                }
                Ok(())
            }
            SiteKindTag::Proxy => {
                let upstream = snapshot
                    .upstream
                    .as_deref()
                    .ok_or_else(|| QrError::UpstreamNotLoopback("missing upstream".into()))?;
                validate_upstream(upstream, own_ports)?;
                Ok(())
            }
        }
    }

    pub fn list_releases(&self, site: &str) -> QrResult<Vec<ReleaseInfo>> {
        let dir = self.releases_dir(site);
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with('.') || !e.path().is_dir() {
                    continue;
                }
                let modified = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                out.push(ReleaseInfo {
                    complete: e.path().join("manifest.toml").exists(),
                    version: name,
                    modified,
                });
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.modified));
        Ok(out)
    }

    /// Move non-kept complete releases to trash and delete them. Returns per-version results.
    pub fn gc(
        &self,
        site: &str,
        retain: usize,
        keep: &[String],
    ) -> Vec<(String, Result<(), String>)> {
        let mut results = Vec::new();
        let releases = match self.list_releases(site) {
            Ok(r) => r.into_iter().filter(|x| x.complete).collect::<Vec<_>>(),
            Err(_) => return results,
        };
        let keep_set: std::collections::HashSet<&str> = keep.iter().map(|s| s.as_str()).collect();
        let mut count = 0usize;
        for rel in &releases {
            if keep_set.contains(rel.version.as_str()) {
                count += 1;
                continue;
            }
            if count < retain {
                count += 1;
                continue;
            }
            let src = self.release_dir(site, &rel.version);
            let ts = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let trash_dst = self
                .trash_dir()
                .join(site)
                .join(format!("{}-{ts}", rel.version));
            let res = (|| -> Result<(), String> {
                std::fs::create_dir_all(trash_dst.parent().unwrap()).map_err(|e| e.to_string())?;
                std::fs::rename(&src, &trash_dst).map_err(|e| e.to_string())?;
                remove_tree(&trash_dst).map_err(|e| e.to_string())
            })();
            results.push((rel.version.clone(), res));
        }
        results
    }
}
