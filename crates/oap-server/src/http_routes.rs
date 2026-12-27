//! Axum HTTP router: `/api/v1/health`, anti-CSWSH & authenticated `/ws`, and static `web/dist`
//! asset serving with strict CSP, exact MIME types, SPA fallback, and canonical path-traversal
//! rejection.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Query, Request, State, WebSocketUpgrade};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use oap_protocol::{HealthResponse, HealthStatus, MAX_CLIENT_FRAME_BYTES};
use serde::Deserialize;

use crate::security::{
    STRICT_CSP_HEADER, validate_host_header, validate_ws_origin_header, verify_bearer_token,
};
use crate::state::AppState;
use crate::ws::handle_socket;

/// Builds the complete Axum router for `oap-server`, enforcing `Host` validation across all
/// HTTP endpoints and `Origin` validation on `GET /ws` BEFORE WebSocket upgrade extraction.
pub fn build_router(state: Arc<AppState>) -> Router {
    let ws_route = Router::new()
        .route("/ws", get(ws_upgrade_handler))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            ws_origin_guard,
        ));
    Router::new()
        .route("/api/v1/health", get(health_handler))
        .merge(ws_route)
        .fallback(get(static_asset_handler))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            host_header_guard,
        ))
        .with_state(state)
}

async fn host_header_guard(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    if !validate_host_header(
        request.headers(),
        state.bound_addr,
        &state.config.allowed_hosts,
    ) {
        return (StatusCode::FORBIDDEN, "forbidden host").into_response();
    }
    next.run(request).await
}

async fn ws_origin_guard(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    if !validate_ws_origin_header(
        request.headers(),
        state.bound_addr,
        &state.config.allowed_origins,
    ) {
        return (StatusCode::FORBIDDEN, "forbidden origin").into_response();
    }
    next.run(request).await
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Response {
    let latest_seq = state.latest_seq().unwrap_or(0);
    let body = HealthResponse {
        status: HealthStatus::Ok,
        version: state.version.clone(),
        event_log_id: state.event_log_id.clone(),
        latest_seq,
    };
    (StatusCode::OK, Json(body)).into_response()
}

#[derive(Debug, Deserialize)]
struct WsAuthQuery {
    #[serde(default)]
    token: Option<String>,
}

async fn ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<WsAuthQuery>,
) -> Response {
    if let Some(expected_token) = state.config.normalized_auth_token() {
        let supplied = extract_bearer_header(&headers).or(query.token.as_deref());
        let authorized =
            supplied.is_some_and(|candidate| verify_bearer_token(expected_token, candidate));
        if !authorized {
            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
    }

    ws.max_message_size(MAX_CLIENT_FRAME_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, state))
}

fn extract_bearer_header(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let rest = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let trimmed = rest.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

async fn static_asset_handler(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let raw_path = uri.path();

    // Never serve SPA fallback for unknown API or WebSocket paths.
    if raw_path == "/api" || raw_path.starts_with("/api/") || raw_path == "/ws" {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }

    // Reject encoded or raw traversal sequences fail-closed (never falling back to index.html).
    if has_traversal_attempt(raw_path) {
        return with_security_headers((StatusCode::BAD_REQUEST, "invalid path").into_response());
    }

    let Some(ref dist_dir) = state.config.web_dist_dir else {
        return with_security_headers(
            (StatusCode::NOT_FOUND, "web_dist not configured").into_response(),
        );
    };
    let Ok(canonical_root) = tokio::fs::canonicalize(dist_dir).await else {
        return with_security_headers(
            (StatusCode::NOT_FOUND, "web_dist directory unavailable").into_response(),
        );
    };

    let rel = raw_path.trim_start_matches('/');
    let requested = if rel.is_empty() {
        PathBuf::from("index.html")
    } else {
        PathBuf::from(rel)
    };

    if !is_safe_relative_subpath(&requested) {
        return with_security_headers((StatusCode::BAD_REQUEST, "invalid path").into_response());
    }

    let candidate = canonical_root.join(&requested);
    match resolve_within_root(&canonical_root, &candidate).await {
        ResolveResult::File(safe_path) => serve_file(&safe_path).await,
        ResolveResult::EscapedRoot => {
            with_security_headers((StatusCode::FORBIDDEN, "forbidden path").into_response())
        }
        ResolveResult::Missing => {
            // SPA fallback ONLY for non-asset client routes without a file extension.
            if should_spa_fallback(rel) {
                let index_path = canonical_root.join("index.html");
                if let ResolveResult::File(safe_index) =
                    resolve_within_root(&canonical_root, &index_path).await
                {
                    return serve_file(&safe_index).await;
                }
            }
            with_security_headers((StatusCode::NOT_FOUND, "not found").into_response())
        }
    }
}

enum ResolveResult {
    File(PathBuf),
    EscapedRoot,
    Missing,
}

async fn resolve_within_root(canonical_root: &Path, candidate: &Path) -> ResolveResult {
    let Ok(canonical_candidate) = tokio::fs::canonicalize(candidate).await else {
        return ResolveResult::Missing;
    };
    if !canonical_candidate.starts_with(canonical_root) {
        return ResolveResult::EscapedRoot;
    }
    match tokio::fs::metadata(&canonical_candidate).await {
        Ok(meta) if meta.is_file() => ResolveResult::File(canonical_candidate),
        _ => ResolveResult::Missing,
    }
}

async fn serve_file(path: &Path) -> Response {
    let Ok(bytes) = tokio::fs::read(path).await else {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    };
    let mime = mime_for_path(path);
    let mut response = (StatusCode::OK, bytes).into_response();
    if let Ok(ct) = HeaderValue::from_str(mime) {
        response.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    with_security_headers(response)
}

fn with_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_CSP_HEADER),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn has_traversal_attempt(raw_path: &str) -> bool {
    let lower = raw_path.to_ascii_lowercase();
    lower.contains("..")
        || lower.contains("%2e")
        || lower.contains('\\')
        || lower.contains("%5c")
        || lower.contains("%00")
        || raw_path.bytes().any(|b| b == 0)
}

fn is_safe_relative_subpath(path: &Path) -> bool {
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => return false,
        }
    }
    true
}

fn should_spa_fallback(rel: &str) -> bool {
    if rel.starts_with("assets/") || rel.starts_with("fonts/") {
        return false;
    }
    let last_segment = rel.rsplit('/').next().unwrap_or(rel);
    !last_segment.contains('.')
}

fn mime_for_path(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("woff2") => "font/woff2",
        Some("svg") => "image/svg+xml",
        Some("webmanifest") => "application/manifest+json",
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
