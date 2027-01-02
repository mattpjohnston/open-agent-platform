//! Axum HTTP router: `/api/v1/health`, cookie auth (`/api/v1/auth/{status,exchange,logout}`),
//! anti-CSWSH & authenticated `/ws` (Bearer header or `HttpOnly; SameSite=Strict` cookie — never
//! `?token=`), and static `web/dist` asset serving (explicit `--web-dist` or embedded assets) with
//! strict CSP, exact MIME types, SPA fallback, and canonical path-traversal rejection.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Request, State, WebSocketUpgrade};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use oap_protocol::{HealthResponse, HealthStatus, MAX_CLIENT_FRAME_BYTES};
use serde::{Deserialize, Serialize};

use crate::security::{
    STRICT_CSP_HEADER, format_clear_session_cookie, format_session_cookie, request_is_https,
    validate_host_header, validate_ws_origin_header, verify_bearer_token, verify_session_cookie,
};
use crate::state::AppState;
use crate::ws::handle_socket_with_guard;

mod embedded_assets {
    include!(concat!(env!("OUT_DIR"), "/embedded_web_dist.rs"));
}

/// `true` when `web/dist/index.html` was embedded into `oap-server` at compile time.
pub const HAS_EMBEDDED_WEB_DIST: bool = embedded_assets::HAS_EMBEDDED_WEB_DIST;

/// Builds the complete Axum router for `oap-server`, enforcing `Host` validation across all
/// HTTP endpoints and `Origin` validation on `GET /ws` and auth cookie mutation endpoints.
pub fn build_router(state: Arc<AppState>) -> Router {
    let origin_guarded = Router::new()
        .route("/ws", get(ws_upgrade_handler))
        .route("/api/v1/auth/exchange", post(auth_exchange_handler))
        .route("/api/v1/auth/logout", post(auth_logout_handler))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            ws_origin_guard,
        ));
    Router::new()
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/auth/status", get(auth_status_handler))
        .merge(origin_guarded)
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

#[derive(Debug, Serialize)]
struct AuthStatusResponse {
    auth_required: bool,
    authenticated: bool,
}

#[derive(Debug, Deserialize)]
struct AuthExchangeRequest {
    token: String,
}

fn is_request_authenticated(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(expected_token) = state.config.normalized_auth_token() else {
        return true;
    };
    if let Some(bearer) = extract_bearer_header(headers)
        && verify_bearer_token(expected_token, bearer)
    {
        return true;
    }
    if let Some(cookie_tag) = state.expected_session_cookie_tag()
        && verify_session_cookie(headers, &cookie_tag)
    {
        return true;
    }
    false
}

async fn auth_status_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let auth_required = state.config.normalized_auth_token().is_some();
    let authenticated = is_request_authenticated(&state, &headers);
    (
        StatusCode::OK,
        Json(AuthStatusResponse {
            auth_required,
            authenticated,
        }),
    )
        .into_response()
}

async fn auth_exchange_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    payload: Result<Json<AuthExchangeRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Some(expected_token) = state.config.normalized_auth_token() else {
        return (
            StatusCode::OK,
            Json(AuthStatusResponse {
                auth_required: false,
                authenticated: true,
            }),
        )
            .into_response();
    };
    let Ok(Json(req)) = payload else {
        return (StatusCode::BAD_REQUEST, "invalid auth payload").into_response();
    };
    if !verify_bearer_token(expected_token, req.token.trim()) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let Some(tag) = state.expected_session_cookie_tag() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "auth unavailable").into_response();
    };
    let cookie = format_session_cookie(&tag, request_is_https(&headers));
    let mut response = (
        StatusCode::OK,
        Json(AuthStatusResponse {
            auth_required: true,
            authenticated: true,
        }),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, val);
    }
    response
}

async fn auth_logout_handler(headers: HeaderMap) -> Response {
    let cookie = format_clear_session_cookie(request_is_https(&headers));
    let mut response = (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, val);
    }
    response
}

fn query_contains_token_param(query: Option<&str>) -> bool {
    let Some(raw) = query else {
        return false;
    };
    raw.split('&').any(|pair| {
        let key = pair.split('=').next().unwrap_or("");
        key.eq_ignore_ascii_case("token")
    })
}

async fn ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    // Unconditionally reject `?token=` query parameters even when server auth is unset so URLs
    // carrying credentials are never accepted or logged (`docs/v2/SECURITY.md` §3.2).
    if query_contains_token_param(uri.query()) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    if !is_request_authenticated(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }

    // Acquire the WS task guard BEFORE checking `is_ws_shutting_down()` (Dekker barrier) so a
    // pending upgrade can never slip past `RunningServer::shutdown`'s drain check.
    let ws_guard = state.enter_ws_task();
    if state.is_ws_shutting_down() {
        return (StatusCode::SERVICE_UNAVAILABLE, "server shutting down").into_response();
    }

    ws.max_message_size(MAX_CLIENT_FRAME_BYTES)
        .on_upgrade(move |socket| handle_socket_with_guard(socket, state, ws_guard))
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

    let rel = raw_path.trim_start_matches('/');
    let requested_rel = if rel.is_empty() { "index.html" } else { rel };
    let requested = PathBuf::from(requested_rel);
    if !is_safe_relative_subpath(&requested) {
        return with_security_headers((StatusCode::BAD_REQUEST, "invalid path").into_response());
    }

    if let Some(ref dist_dir) = state.config.web_dist_dir {
        let Ok(canonical_root) = tokio::fs::canonicalize(dist_dir).await else {
            return with_security_headers(
                (StatusCode::NOT_FOUND, "web_dist directory unavailable").into_response(),
            );
        };
        let candidate = canonical_root.join(&requested);
        return match resolve_within_root(&canonical_root, &candidate).await {
            ResolveResult::File(safe_path) => serve_file(&safe_path).await,
            ResolveResult::EscapedRoot => {
                with_security_headers((StatusCode::FORBIDDEN, "forbidden path").into_response())
            }
            ResolveResult::Missing => {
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
        };
    }

    if let Some(bytes) = lookup_embedded_asset(requested_rel) {
        return serve_static_bytes(bytes, Path::new(requested_rel));
    }
    if should_spa_fallback(rel)
        && let Some(index_bytes) = lookup_embedded_asset("index.html")
    {
        return serve_static_bytes(index_bytes, Path::new("index.html"));
    }
    with_security_headers((StatusCode::NOT_FOUND, "web_dist not configured").into_response())
}

fn lookup_embedded_asset(rel: &str) -> Option<&'static [u8]> {
    embedded_assets::EMBEDDED_WEB_DIST
        .iter()
        .find_map(|(path, bytes)| (*path == rel).then_some(*bytes))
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
    serve_bytes(bytes, path)
}

fn serve_static_bytes(bytes: &'static [u8], path: &Path) -> Response {
    serve_bytes(bytes.to_vec(), path)
}

fn serve_bytes(bytes: Vec<u8>, path: &Path) -> Response {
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
