use super::*;
use axum::Router;
use axum::extract::Request;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::ServiceExt;
use vm2_panel::app::panel_app;
use vm2_panel::config::{Env, PanelConfig};
use vm2_panel::state::PanelStateBuilder;
use vm2_panel::store::{MemorySessions, MemorySettings, MemoryUsers};

static SOCKETS: AtomicUsize = AtomicUsize::new(0);

fn socket_path() -> PathBuf {
    let n = SOCKETS.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(format!("/tmp/vm2-recovery-{}-{n}.sock", std::process::id()))
}

/// A stand-in for the recovery service. `/action` answers with the given status and records bodies.
fn service(status: StatusCode) -> (PathBuf, Arc<Mutex<Vec<Value>>>) {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let app = Router::new()
        .route(
            "/action",
            post(move |body: Bytes| async move {
                log.lock()
                    .unwrap()
                    .push(serde_json::from_slice(&body).unwrap());
                json_response(status, &json!({"state": "unlocked"}))
            }),
        )
        .route(
            "/page/view",
            get(|| async {
                Response::builder()
                    .header("content-type", "text/html; charset=utf-8")
                    .header("content-security-policy", "default-src 'none'")
                    .header("set-cookie", "leak=1")
                    .body(Body::from("<html>recovery</html>"))
                    .unwrap()
            }),
        );
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (path, seen)
}

fn extension(socket: Option<PathBuf>) -> (RecoveryExtension, Arc<AtomicUsize>) {
    let refreshed = Arc::new(AtomicUsize::new(0));
    let counter = refreshed.clone();
    let ext = RecoveryExtension::new(
        socket,
        Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }),
    );
    (ext, refreshed)
}

fn session(role: &str) -> AuthContext {
    AuthContext {
        kind: AuthKind::Session,
        user: Some("alice".into()),
        role: Some(role.into()),
        user_id: Some("tenant-0001".into()),
        token: "kin-panel-secret".into(),
        ..AuthContext::master()
    }
}

fn meta(headers: &[(&str, &str)]) -> RequestMeta {
    RequestMeta {
        method: "POST".into(),
        raw_url: ACTION.into(),
        path: ACTION.into(),
        search: String::new(),
        headers: vm2_panel::node_headers::NodeHeaders::from_pairs(headers.iter().copied()),
        remote_addr: None,
        encrypted: false,
    }
}

const BEARER: (&str, &str) = ("authorization", "Bearer kin-panel-secret");

async fn act(ext: &RecoveryExtension, auth: &AuthContext, body: &'static str) -> Response {
    ext.service
        .action(auth, &meta(&[BEARER]), &Env::default(), Body::from(body))
        .await
}

#[test]
fn only_admin_and_tenants_may_use_recovery_paths() {
    let (ext, _) = extension(None);
    for path in [ACTION, PAGE, GRAPH] {
        assert!(ext.authorize("GET", path, PanelRole::User).unwrap().ok);
        assert!(ext.authorize("GET", path, PanelRole::Admin).unwrap().ok);
        assert!(!ext.authorize("GET", path, PanelRole::Super).unwrap().ok);
    }
    for path in ["/api/panel/vms", "/api/panel/device-recovery-other"] {
        assert!(ext.authorize("GET", path, PanelRole::User).is_none());
    }
}

#[tokio::test]
async fn the_menu_view_is_added_only_when_enabled() {
    let (on, _) = extension(Some(socket_path()));
    let (off, _) = extension(None);
    assert!(on.rewrite_json_for(&session("user"), "/api/panel/me"));
    assert!(!on.rewrite_json_for(&session("super"), "/api/panel/me"));
    assert!(!on.rewrite_json_for(&session("user"), "/api/panel/vms"));
    assert!(!off.rewrite_json_for(&session("user"), "/api/panel/me"));
    let mut me = json!({"views": ["vm"], "data": {"views": ["vm"]}});
    for _ in 0..2 {
        on.rewrite_json(&session("user"), "/api/panel/me", &mut me)
            .await
            .unwrap();
    }
    assert_eq!(
        me,
        json!({"views": ["vm", VIEW], "data": {"views": ["vm", VIEW]}})
    );
}

#[tokio::test]
async fn identity_comes_from_the_session_and_the_token_is_not_forwarded() {
    let (path, seen) = service(StatusCode::OK);
    let (ext, refreshed) = extension(Some(path));
    let body = r#"{"action":"list","identity":{"id":"other"},"role":"admin"}"#;
    let response = act(&ext, &session("user"), body).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let sent = seen.lock().unwrap()[0].clone();
    assert_eq!(sent["identity"]["id"], "tenant-0001");
    assert_eq!(sent["identity"]["role"], "user");
    assert_eq!(sent["request"]["identity"]["id"], "other");
    assert!(!sent.to_string().contains("kin-panel-secret"));
    assert_eq!(refreshed.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn keys_cookies_foreign_sites_and_other_roles_never_reach_the_service() {
    let (path, seen) = service(StatusCode::OK);
    let (ext, _) = extension(Some(path));
    let list = || Body::from(r#"{"action":"list"}"#);
    let user = session("user");
    let mut no_id = session("user");
    no_id.user_id = None;
    let foreign = meta(&[BEARER, ("sec-fetch-site", "cross-site")]);
    let cookie_only = meta(&[("cookie", "kin_panel_token=kin-panel-secret")]);
    for (auth, meta) in [
        (&AuthContext::master(), &meta(&[BEARER])),
        (&AuthContext::integration(), &meta(&[BEARER])),
        (&session("super"), &meta(&[BEARER])),
        (&no_id, &meta(&[BEARER])),
        (&user, &foreign),
        (&user, &cookie_only),
    ] {
        let response = ext
            .service
            .action(auth, meta, &Env::default(), list())
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    for bad in ["{", "[]", "null"] {
        assert_eq!(
            act(&ext, &user, bad).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let large = Body::from(format!(r#"{{"action":"{}"}}"#, "x".repeat(MAX_BODY)));
    let response = ext
        .service
        .action(&user, &meta(&[BEARER]), &Env::default(), large)
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn unlock_refreshes_bans_and_an_unknown_outcome_refreshes_twice() {
    const CONFIRM: &str = r#"{"action":"confirm"}"#;
    for (status, now, later) in [
        (StatusCode::OK, 1, 1),
        (StatusCode::FORBIDDEN, 0, 0),
        (StatusCode::GATEWAY_TIMEOUT, 1, 2),
    ] {
        let (path, _) = service(status);
        let (ext, refreshed) = extension(Some(path));
        assert_eq!(act(&ext, &session("user"), CONFIRM).await.status(), status);
        assert_eq!(refreshed.load(Ordering::SeqCst), now, "{status}");
        tokio::time::sleep(LATE_REFRESH + Duration::from_secs(1)).await;
        assert_eq!(refreshed.load(Ordering::SeqCst), later, "{status}");
    }
}

#[tokio::test]
async fn a_missing_service_is_a_plain_503_and_nothing_else() {
    for socket in [None, Some(socket_path())] {
        let (ext, refreshed) = extension(socket);
        let response = act(&ext, &session("user"), r#"{"action":"confirm"}"#).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(refreshed.load(Ordering::SeqCst), 0);
        let page = ext.service.page("/page/view").await;
        assert_eq!(page.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[tokio::test]
async fn pages_are_mounted_behind_panel_login_and_keep_only_known_headers() {
    let (path, _) = service(StatusCode::OK);
    let (ext, _) = extension(Some(path));
    let state = PanelStateBuilder::new(
        PanelConfig::from_env(Env::from_pairs([("KIN_API_KEY", "sk-test-panel")])),
        Arc::new(MemorySettings::new()),
        Arc::new(MemoryUsers::new()),
        Arc::new(MemorySessions::new()),
    )
    .extension(Arc::new(ext))
    .build();
    let app = panel_app(state);
    let ask = |uri: &str, key: Option<&str>| {
        let mut request = Request::builder().uri(uri);
        if let Some(key) = key {
            request = request.header("authorization", format!("Bearer {key}"));
        }
        app.clone().oneshot(request.body(Body::empty()).unwrap())
    };
    assert_eq!(
        ask(PAGE, None).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let page = ask(PAGE, Some("sk-test-panel")).await.unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(
        page.headers()["content-security-policy"],
        "default-src 'none'"
    );
    assert!(!page.headers().contains_key("set-cookie"));
    let odd = format!("{GRAPH}/vendor/a%2Fb");
    let vendor = ask(&odd, Some("sk-test-panel")).await.unwrap();
    assert_eq!(vendor.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_closed_browser_does_not_skip_the_ban_refresh() {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let app = Router::new().route(
        "/action",
        post(|| async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            json_response(StatusCode::OK, &json!({}))
        }),
    );
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    let (ext, refreshed) = extension(Some(path));
    let user = session("user");
    let request = act(&ext, &user, r#"{"action":"confirm"}"#);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), request)
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(refreshed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn calls_beyond_the_limit_are_refused_at_once() {
    let (path, _) = service(StatusCode::OK);
    let (ext, _) = extension(Some(path));
    let held = ext
        .service
        .calls
        .try_acquire_many(MAX_CALLS as u32)
        .unwrap();
    let busy = ext.service.page("/page/view").await;
    assert_eq!(busy.status(), StatusCode::TOO_MANY_REQUESTS);
    drop(held);
    assert_eq!(
        ext.service.page("/page/view").await.status(),
        StatusCode::OK
    );
}

#[test]
fn recovery_requests_do_not_flush_panel_caches() {
    let plan = vm2_panel::mutation::mutation_plan("POST", ACTION).unwrap();
    assert!(plan.is_none());
    assert!(!vm2_panel::mutation::should_sync_scheduler("POST", ACTION));
}

/// A console session outlives the login cookie, and the pages can only be opened with the cookie.
#[tokio::test]
async fn open_renews_the_page_cookie_without_calling_the_service() {
    let (path, seen) = service(StatusCode::OK);
    let (ext, _) = extension(Some(path));
    let https = meta(&[BEARER, ("x-forwarded-proto", "https")]);
    let open = || Body::from(r#"{"action":"open"}"#);
    for role in ["admin", "user"] {
        let auth = session(role);
        let reply = ext
            .service
            .action(&auth, &https, &Env::default(), open())
            .await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()["cache-control"], "no-store");
        let cookie = reply.headers()["set-cookie"].to_str().unwrap();
        assert!(cookie.starts_with("kin_panel_token=kin-panel-secret; "));
        for part in ["HttpOnly", "SameSite=Lax", "Secure"] {
            assert!(cookie.contains(part), "{cookie}");
        }
    }
    // A cookie alone cannot renew itself.
    let reply = ext
        .service
        .action(&session("user"), &meta(&[]), &Env::default(), open())
        .await;
    assert_eq!(reply.status(), StatusCode::FORBIDDEN);
    assert!(!reply.headers().contains_key("set-cookie"));
    assert!(seen.lock().unwrap().is_empty());
}
