use crate::config::SiteKindTag;
use crate::daemon::Daemon;
use crate::error::QrError;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use subtle::ConstantTimeEq;

type ApiResult<T> = Result<Json<T>, (StatusCode, Json<serde_json::Value>)>;

fn err_resp(e: QrError) -> (StatusCode, Json<serde_json::Value>) {
    let status = e.status();
    (
        status,
        Json(json!({ "error": { "code": e.code(), "message": e.to_string() } })),
    )
}

impl From<QrError> for (StatusCode, Json<serde_json::Value>) {
    fn from(e: QrError) -> Self {
        err_resp(e)
    }
}

#[derive(Clone)]
pub struct ControlState {
    pub daemon: Arc<Daemon>,
}

async fn auth_mw(State(state): State<ControlState>, req: Request<Body>, next: Next) -> Response {
    let expected = state.daemon.current_token().await;
    let provided = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    let ok: bool = expected.as_bytes().ct_eq(provided.as_bytes()).into();
    if !ok || expected.is_empty() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": "unauthorized", "message": "authentication required" } })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

async fn status(State(state): State<ControlState>) -> ApiResult<serde_json::Value> {
    let daemon = &state.daemon;
    let mut sites = Vec::new();
    for name in daemon.store.list_site_names() {
        if let Ok(mf) = daemon.store.load_site_manifest(&name) {
            let current = daemon.store.load_current(&name).ok().flatten();
            sites.push(json!({
                "site": name,
                "host": mf.host,
                "kind": match mf.kind { SiteKindTag::Static => "static", SiteKindTag::Proxy => "proxy" },
                "current": current.as_ref().map(|c| c.current.clone()),
                "previous": current.and_then(|c| c.previous),
            }));
        }
    }
    Ok(Json(
        json!({ "version": env!("CARGO_PKG_VERSION"), "sites": sites }),
    ))
}

async fn list_releases(
    State(state): State<ControlState>,
    Path(site): Path<String>,
) -> ApiResult<serde_json::Value> {
    crate::config::validate_name(&site)?;
    let daemon = &state.daemon;
    daemon.store.load_site_manifest(&site)?;
    let current = daemon.store.load_current(&site).ok().flatten();
    let releases = daemon.store.list_releases(&site)?;
    Ok(Json(json!({
        "site": site,
        "current": current.as_ref().map(|c| c.current.clone()),
        "previous": current.as_ref().and_then(|c| c.previous.clone()),
        "releases": releases.iter().map(|r| json!({
            "version": r.version,
            "complete": r.complete,
            "current": current.as_ref().map(|c| c.current == r.version).unwrap_or(false),
            "previous": current.as_ref().and_then(|c| c.previous.as_ref().map(|p| p == &r.version)).unwrap_or(false),
        })).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct RegisterReq {
    pub host: String,
    pub kind: String,
}

async fn register_site(
    State(state): State<ControlState>,
    Path(site): Path<String>,
    Json(body): Json<RegisterReq>,
) -> ApiResult<serde_json::Value> {
    let kind = match body.kind.as_str() {
        "static" => SiteKindTag::Static,
        "proxy" => SiteKindTag::Proxy,
        other => return Err(err_resp(QrError::InvalidName(format!("kind:{other}")))),
    };
    let mf = state.daemon.register_site(&site, &body.host, kind).await?;
    Ok(Json(
        json!({ "site": site, "host": mf.host, "kind": body.kind }),
    ))
}

async fn remove_site(
    State(state): State<ControlState>,
    Path(site): Path<String>,
) -> ApiResult<serde_json::Value> {
    state.daemon.remove_site(&site).await?;
    Ok(Json(json!({ "site": site, "removed": true })))
}

#[derive(Deserialize)]
pub struct ActivateReq {
    pub version: String,
}

async fn activate(
    State(state): State<ControlState>,
    Path(site): Path<String>,
    Json(body): Json<ActivateReq>,
) -> ApiResult<serde_json::Value> {
    let st = state.daemon.activate(&site, &body.version).await?;
    Ok(Json(
        json!({ "site": st.site, "current": st.current, "previous": st.previous }),
    ))
}

async fn rollback(
    State(state): State<ControlState>,
    Path(site): Path<String>,
) -> ApiResult<serde_json::Value> {
    let st = state.daemon.rollback(&site).await?;
    Ok(Json(
        json!({ "site": st.site, "current": st.current, "previous": st.previous }),
    ))
}

pub fn router(daemon: Arc<Daemon>) -> Router {
    let state = ControlState {
        daemon: daemon.clone(),
    };
    let api = Router::new()
        .route("/control/v1/status", get(status))
        .route("/control/v1/sites/{site}/releases", get(list_releases))
        .route(
            "/control/v1/sites/{site}",
            put(register_site).delete(remove_site),
        )
        .route("/control/v1/sites/{site}/activate", post(activate))
        .route("/control/v1/sites/{site}/rollback", post(rollback))
        .layer(axum::extract::DefaultBodyLimit::max(
            daemon.cfg.limits.control_body_limit_bytes as usize,
        ))
        .layer(middleware::from_fn_with_state(state.clone(), auth_mw))
        .with_state(state);
    Router::new().route("/healthz", get(healthz)).merge(api)
}
