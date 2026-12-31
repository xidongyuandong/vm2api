//! Device recovery centre: menu entry, authorization, forwarding and ban cache refresh.
//!
//! The feature itself runs in a separate local process. Without `VM2API_RECOVERY_SOCKET` the menu
//! entry is hidden and every route answers that the feature is not enabled.
mod client;

use axum::body::Body;
use axum::extract::{Extension, Path as PathParam, State};
use axum::response::Response;
use axum::routing::{MethodRouter, get, post};
use bytes::Bytes;
use client::CallError;
use http::{HeaderValue, StatusCode, header};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use vm2_panel::acl::{AclDecision, PanelRole};
use vm2_panel::auth::{AuthContext, AuthKind};
use vm2_panel::body::read_json_body;
use vm2_panel::config::Env;
use vm2_panel::ext::PanelExtension;
use vm2_panel::handlers::RequestMeta;
use vm2_panel::response::json as json_response;
use vm2_panel::routes::spec::Method;
use vm2_panel::state::PanelState;

pub const SOCKET_ENV: &str = "VM2API_RECOVERY_SOCKET";
const VIEW: &str = "device-recovery";
const ACTION: &str = "/api/panel/device-recovery";
const PAGE: &str = "/api/panel/device-recovery/view";
const GRAPH: &str = "/api/panel/device-recovery/kb-graph";
const VENDOR: &str = "/api/panel/device-recovery/kb-graph/vendor/:file";

/// Answered here, not by the service: renews the cookie that opens the pages.
const OPEN: &str = "open";

const MAX_BODY: usize = 4096;
const PAGE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longer than the service's own analysis limit, so its answer wins.
const ACTION_TIMEOUT: Duration = Duration::from_secs(210);
/// An interrupted unlock can still commit; refresh once more after its transaction must have ended.
const LATE_REFRESH: Duration = Duration::from_secs(35);
/// Bounds the memory all buffered answers can take together.
const MAX_CALLS: usize = 16;
const PASSED_HEADERS: [header::HeaderName; 4] = [
    header::CONTENT_TYPE,
    header::CACHE_CONTROL,
    header::CONTENT_SECURITY_POLICY,
    header::X_CONTENT_TYPE_OPTIONS,
];

type Refresh = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone)]
struct Service {
    socket: Option<Arc<PathBuf>>,
    refresh_bans: Refresh,
    calls: Arc<Semaphore>,
}

pub struct RecoveryExtension {
    service: Service,
}

impl RecoveryExtension {
    pub fn from_env(store: vm2_store::Store) -> Self {
        let socket = std::env::var(SOCKET_ENV).ok().and_then(|raw| {
            let path = PathBuf::from(raw.trim());
            if path.is_absolute() {
                return Some(path);
            }
            if !path.as_os_str().is_empty() {
                tracing::warn!("{SOCKET_ENV} must be an absolute path; device recovery is off");
            }
            None
        });
        Self::new(
            socket,
            Arc::new(move || {
                store
                    .cache()
                    .on_tables_mutated(&["refusal_device_blocks", "refusal_session_blocks"]);
            }),
        )
    }

    fn new(socket: Option<PathBuf>, refresh_bans: Refresh) -> Self {
        Self {
            service: Service {
                socket: socket.map(Arc::new),
                refresh_bans,
                calls: Arc::new(Semaphore::new(MAX_CALLS)),
            },
        }
    }
}

fn is_recovery_path(path: &str) -> bool {
    path.strip_prefix(ACTION)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn may_use(role: PanelRole) -> bool {
    matches!(role, PanelRole::Admin | PanelRole::User)
}

fn add_view(views: Option<&mut Value>) {
    if let Some(views) = views.and_then(Value::as_array_mut)
        && !views.iter().any(|view| view == VIEW)
    {
        views.push(json!(VIEW));
    }
}

/// The recovery pages read `error` as a plain string.
fn refuse(status: StatusCode, message: &str) -> Response {
    json_response(status, &json!({ "error": message }))
}

/// The server renews a session while it is in use, but the login cookie keeps its first expiry. The
/// console goes on with its stored token, while opening a page, which only sends the cookie, fails.
/// The caller has just proved it holds this token, so it gets the same token back as a cookie.
fn renew_cookie(auth: &AuthContext, meta: &RequestMeta, env: &Env) -> Response {
    use vm2_panel::security::{panel_cookie_secure, panel_session_cookie};
    let secure = panel_cookie_secure(&meta.headers, meta.encrypted, env);
    let Ok(cookie) = HeaderValue::from_str(&panel_session_cookie(&auth.token, secure)) else {
        return vm2_panel::response::internal_error();
    };
    let mut response = json_response(StatusCode::OK, &json!({ "ok": true }));
    let headers = response.headers_mut();
    headers.insert(header::SET_COOKIE, cookie);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[async_trait::async_trait]
impl PanelExtension for RecoveryExtension {
    fn authorize(&self, _method: &str, path: &str, role: PanelRole) -> Option<AclDecision> {
        is_recovery_path(path).then(|| {
            if may_use(role) {
                AclDecision::allow(role)
            } else {
                AclDecision::deny(role, "当前账号无权使用设备恢复中心")
            }
        })
    }

    fn routes(&self) -> Vec<(Method, &'static str, MethodRouter<PanelState>)> {
        let page = |target: &'static str| {
            let service = self.service.clone();
            get(move || async move { service.page(target).await })
        };
        let vendor = self.service.clone();
        let action = self.service.clone();
        vec![
            (Method::Get, PAGE, page("/page/view")),
            (Method::Get, GRAPH, page("/page/kb-graph")),
            (
                Method::Get,
                VENDOR,
                get(
                    move |PathParam(file): PathParam<String>| async move { vendor.vendor(&file).await },
                ),
            ),
            (
                Method::Post,
                ACTION,
                post(
                    move |State(state): State<PanelState>,
                          Extension(auth): Extension<AuthContext>,
                          Extension(meta): Extension<RequestMeta>,
                          body: Body| async move {
                        action.action(&auth, &meta, &state.config.env, body).await
                    },
                ),
            ),
        ]
    }

    fn rewrite_json_for(&self, auth: &AuthContext, path: &str) -> bool {
        path == "/api/panel/me" && self.service.socket.is_some() && may_use(auth.identity().role)
    }

    async fn rewrite_json(
        &self,
        _auth: &AuthContext,
        _path: &str,
        value: &mut Value,
    ) -> Result<(), Response> {
        // `/me` carries the same payload at the top level and under `data`.
        add_view(value.get_mut("views"));
        add_view(value.pointer_mut("/data/views"));
        Ok(())
    }
}

impl Service {
    async fn forward(
        &self,
        method: http::Method,
        path: &str,
        body: Bytes,
        timeout: Duration,
    ) -> Result<Response, (CallError, Response)> {
        let Some(socket) = &self.socket else {
            return Err((
                CallError::Unreachable,
                refuse(StatusCode::SERVICE_UNAVAILABLE, "设备恢复中心未启用。"),
            ));
        };
        let Ok(_permit) = self.calls.try_acquire() else {
            return Err((
                CallError::Unreachable,
                refuse(
                    StatusCode::TOO_MANY_REQUESTS,
                    "设备恢复服务繁忙，请稍后再试。",
                ),
            ));
        };
        match client::call(socket, method, path, body, timeout).await {
            Ok(reply) => {
                let mut response = Response::new(Body::from(reply.body));
                *response.status_mut() = reply.status;
                for name in PASSED_HEADERS {
                    if let Some(value) = reply.headers.get(&name) {
                        response.headers_mut().insert(name, value.clone());
                    }
                }
                Ok(response)
            }
            Err(error) => {
                tracing::warn!(?error, "recovery service call failed");
                let message = match error {
                    CallError::Unreachable => "设备恢复服务暂不可用，网关其他功能不受影响。",
                    CallError::Interrupted => "设备恢复服务未返回结果，请刷新后核对状态。",
                };
                Err((error, refuse(StatusCode::SERVICE_UNAVAILABLE, message)))
            }
        }
    }

    async fn page(&self, target: &str) -> Response {
        self.forward(http::Method::GET, target, Bytes::new(), PAGE_TIMEOUT)
            .await
            .unwrap_or_else(|(_, response)| response)
    }

    async fn vendor(&self, file: &str) -> Response {
        let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
        if !file.bytes().all(plain) {
            return refuse(StatusCode::NOT_FOUND, "Not Found");
        }
        self.page(&format!("/page/kb-graph/vendor/{file}")).await
    }

    async fn action(
        &self,
        auth: &AuthContext,
        meta: &RequestMeta,
        env: &Env,
        body: Body,
    ) -> Response {
        let role = auth.identity().role;
        // Only a signed-in console session, sent explicitly. A cookie alone is not enough here, and
        // API keys never reach tenant recovery data.
        let bearer = meta.headers.get_or_empty("authorization");
        let explicit = !auth.token.is_empty() && bearer == format!("Bearer {}", auth.token);
        if auth.kind != AuthKind::Session
            || !explicit
            || !may_use(role)
            || vm2_panel::origin::fetch_site_is_foreign(&meta.headers)
        {
            return refuse(StatusCode::FORBIDDEN, "无法核实本人身份或设备归属。");
        }
        let username = auth.user.as_deref().unwrap_or_default();
        let id = match (auth.user_id.as_deref().filter(|id| !id.is_empty()), role) {
            (Some(id), _) => id.to_owned(),
            // The administrator configured in the environment has no user row.
            (None, PanelRole::Admin) => format!("admin:{username}"),
            _ => return refuse(StatusCode::FORBIDDEN, "无法核实本人身份或设备归属。"),
        };
        let request = match read_json_body(body, MAX_BODY).await {
            Ok(value) if value.is_object() => value,
            _ => return refuse(StatusCode::BAD_REQUEST, "请求格式无效。"),
        };
        if request["action"] == OPEN {
            return renew_cookie(auth, meta, env);
        }
        let unlock = request["action"] == "confirm";
        let envelope = json!({
            "identity": {
                "id": id,
                "username": username,
                "role": role.as_str(),
                "session": vm2_panel::security::hash_key(&auth.token),
            },
            "request": request,
        });
        // Detached from the browser connection: closing the tab must not skip the refresh below.
        let service = self.clone();
        let task = tokio::spawn(async move {
            let body = Bytes::from(envelope.to_string());
            let result = service
                .forward(http::Method::POST, "/action", body, ACTION_TIMEOUT)
                .await;
            if unlock {
                service.after_unlock(&result);
            }
            result.unwrap_or_else(|(_, response)| response)
        });
        let mut response = task
            .await
            .unwrap_or_else(|_| vm2_panel::response::internal_error());
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    /// The gateway caches device bans, so an unlock in the database must drop them here.
    fn after_unlock(&self, result: &Result<Response, (CallError, Response)>) {
        let uncertain = match result {
            Ok(response) if response.status().is_success() => false,
            Ok(response) if response.status().is_client_error() => return,
            Err((CallError::Unreachable, _)) => return,
            _ => true,
        };
        (self.refresh_bans)();
        if uncertain {
            let refresh = self.refresh_bans.clone();
            tokio::spawn(async move {
                tokio::time::sleep(LATE_REFRESH).await;
                refresh();
            });
        }
    }
}

#[cfg(test)]
mod tests;
