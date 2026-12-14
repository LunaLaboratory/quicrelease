use serde::Serialize;
use std::io::Write;
use std::path::Path;

pub fn now_rfc3339() -> String {
    let now = time::OffsetDateTime::now_utc();
    now.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[derive(Serialize)]
pub struct AuditRecord<'a> {
    pub ts: String,
    pub op: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<&'a str>,
    pub result: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'a str>,
}

/// Append one JSONL record with a single write (FR-7.2). Best-effort: errors are
/// reported to stderr via tracing but never fail the operation.
pub fn append_audit(
    path: &Path,
    op: &str,
    site: Option<&str>,
    version: Option<&str>,
    result: &str,
    detail: Option<&str>,
) {
    let rec = AuditRecord {
        ts: now_rfc3339(),
        op,
        site,
        version,
        result,
        detail,
    };
    let line = match serde_json::to_string(&rec) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("audit serialize failed: {e}");
            return;
        }
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(mut f) => {
            if let Err(e) = f.write_all(line.as_bytes()) {
                tracing::warn!("audit write failed: {e}");
            }
            if let Err(e) = f.write_all(b"\n") {
                tracing::warn!("audit write newline failed: {e}");
            }
        }
        Err(e) => tracing::warn!("audit open failed: {e}"),
    }
}
