//! Bridge contract tests. One wiremock server plays both Better Auth (under
//! `/api/auth`) and the app API (under `/api/`).

use std::time::Duration;

use serde_json::json;
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{header, method, path},
};

use super::*;
use crate::{
    config::RawConfig,
    controller::{BrowserOpener, ControllerParts, EventSink},
    http::{AppHeaders, HttpApi},
    models::SignOutReason,
    store::{MemoryStore, profile::MemoryProfileStore},
};

struct Quiet;
impl EventSink for Quiet {
    fn authenticated(&self, _: &Value) {}
    fn signed_out(&self, _: SignOutReason) {}
    fn error(&self, _: &Error) {}
    fn focus(&self) {}
}
impl BrowserOpener for Quiet {
    fn open(&self, _: &str) -> std::io::Result<()> {
        Ok(())
    }
}

struct Harness {
    server: MockServer,
    bridge: Arc<Bridge>,
    controller: Arc<Controller>,
}

fn build(uri: &str) -> (Arc<Bridge>, Arc<Controller>) {
    build_with(uri, &[uri], None)
}

fn device_header() -> AppHeaders {
    Arc::new(|| {
        let mut map = HeaderMap::new();
        map.insert("x-device-id", HeaderValue::from_static("device-from-rust"));
        map
    })
}

/// Auth server at `uri`, app APIs at `api_origins`.
fn build_with(
    uri: &str,
    api_origins: &[&str],
    stream_idle_timeout: Option<Duration>,
) -> (Arc<Bridge>, Arc<Controller>) {
    build_with_headers(uri, api_origins, stream_idle_timeout, device_header())
}

fn build_with_headers(
    uri: &str,
    api_origins: &[&str],
    stream_idle_timeout: Option<Duration>,
    headers: AppHeaders,
) -> (Arc<Bridge>, Arc<Controller>) {
    let config = RawConfig {
        base_url: Some(format!("{uri}/api/auth")),
        sign_in_url: Some("http://localhost:3000/desktop".into()),
        scheme: Some("com.example.app".into()),
        api_routes: api_origins
            .iter()
            .map(|origin| ((*origin).to_owned(), vec!["/api/".into()]))
            .collect(),
        stream_idle_timeout,
        ..RawConfig::default()
    }
    .validate()
    .unwrap();
    let http = HttpApi::new(
        config.base_url.clone(),
        Duration::from_secs(2),
        "Test/1.0",
        headers,
    )
    .unwrap();
    let controller = Controller::new(ControllerParts {
        config: Arc::new(config),
        http,
        store: Arc::new(MemoryStore::new()),
        profiles: Arc::new(MemoryProfileStore::default()),
        events: Arc::new(Quiet),
        opener: Arc::new(Quiet),
        deep_links_deliverable: true,
        app_name: "Test".into(),
    });
    (Bridge::new(controller.clone()), controller)
}

impl Harness {
    async fn new() -> Self {
        let server = MockServer::start().await;
        let (bridge, controller) = build(&server.uri());
        Self {
            server,
            bridge,
            controller,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server.uri())
    }

    async fn fetch(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<BridgeBody>,
    ) -> Result<BridgeResponse> {
        self.bridge
            .fetch(
                "main",
                BridgeRequest {
                    id: 1,
                    url: self.url(path),
                    method: method.into(),
                    headers: headers
                        .iter()
                        .map(|(k, v)| ((*k).into(), (*v).into()))
                        .collect(),
                    body,
                },
            )
            .await
    }

    async fn mock_session(&self, token: &str) {
        Mock::given(method("GET"))
            .and(path("/api/auth/get-session"))
            .and(header("authorization", format!("Bearer {token}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "session": { "id": "s1", "token": token, "expiresAt": "2099-01-01T00:00:00.000Z" },
                "user": { "id": "u1", "email": "u1@example.com" }
            })))
            .mount(&self.server)
            .await;
    }

    /// POSTs an empty JSON body to `endpoint`, which the server answers with `answer`.
    async fn post(&self, endpoint: &str, answer: ResponseTemplate) -> BridgeResponse {
        Mock::given(method("POST"))
            .and(path(endpoint))
            .respond_with(answer)
            .mount(&self.server)
            .await;
        self.fetch("POST", endpoint, &[], Some(BridgeBody::Text("{}".into())))
            .await
            .unwrap()
    }

    /// Signs in through the bridge with email OTP.
    async fn sign_in(&self) -> BridgeResponse {
        Mock::given(method("POST"))
            .and(path("/api/auth/sign-in/email-otp"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("set-auth-token", "tok-1")
                    .insert_header("set-cookie", "better-auth.session_token=tok-1; HttpOnly")
                    .set_body_json(json!({ "token": "raw-1", "user": { "id": "u1" } })),
            )
            .mount(&self.server)
            .await;
        self.mock_session("tok-1").await;
        self.fetch(
            "POST",
            "/api/auth/sign-in/email-otp",
            &[("content-type", "application/json")],
            Some(BridgeBody::Text(
                json!({ "email": "u1@example.com", "otp": "123456" }).to_string(),
            )),
        )
        .await
        .unwrap()
    }

    async fn requests(&self, endpoint: &str) -> Vec<Request> {
        self.server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.url.path() == endpoint)
            .collect()
    }
}

fn body_json(response: &BridgeResponse) -> Value {
    match &response.body {
        Some(BridgeBody::Text(text)) => serde_json::from_str(text).unwrap(),
        other => panic!("expected a JSON body, got {other:?}"),
    }
}

fn has_header(response: &BridgeResponse, name: &str) -> bool {
    response
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case(name))
}

#[tokio::test]
async fn an_in_app_sign_in_lands_in_rust_and_returns_no_token() {
    let h = Harness::new().await;
    let response = h.sign_in().await;
    assert_eq!(response.status, 200);
    assert_eq!(
        body_json(&response),
        json!({ "redirect": false, "user": { "id": "u1", "email": "u1@example.com" } })
    );
    assert!(!has_header(&response, "set-auth-token"));
    assert!(!has_header(&response, "set-cookie"));
    assert_eq!(h.controller.bearer_token().await.as_deref(), Some("tok-1"));

    let sign_in = &h.requests("/api/auth/sign-in/email-otp").await[0];
    assert!(
        sign_in.headers.get("authorization").is_none(),
        "sign-in never carries a session"
    );
    assert_eq!(
        sign_in.headers.get("x-device-id").unwrap(),
        "device-from-rust"
    );
}

#[tokio::test]
async fn get_session_is_answered_by_the_controller_without_the_token() {
    let h = Harness::new().await;
    let empty = h
        .fetch("GET", "/api/auth/get-session", &[], None)
        .await
        .unwrap();
    assert_eq!(body_json(&empty), Value::Null);

    h.sign_in().await;
    let response = h
        .fetch("GET", "/api/auth/get-session", &[], None)
        .await
        .unwrap();
    let body = body_json(&response);
    assert_eq!(body["user"]["id"], "u1");
    assert!(body["session"].get("token").is_none());
}

#[tokio::test]
async fn sign_out_always_clears_locally_even_offline() {
    let h = Harness::new().await;
    h.sign_in().await;
    // No sign-out mock: the server call fails, the local sign-out does not.
    let response = h
        .fetch(
            "POST",
            "/api/auth/sign-out",
            &[],
            Some(BridgeBody::Text("{}".into())),
        )
        .await
        .unwrap();
    assert_eq!(body_json(&response), json!({ "success": true }));
    assert_eq!(h.controller.bearer_token().await, None);
}

#[tokio::test]
async fn unknown_and_credential_minting_auth_routes_are_refused_without_a_request() {
    let h = Harness::new().await;
    h.sign_in().await;
    for (method_name, route) in [
        ("GET", "/api/auth/one-time-token/generate"),
        ("GET", "/api/auth/list-sessions"),
        ("POST", "/api/auth/tauri/authorize"),
        ("POST", "/api/auth/tauri/token"),
        ("POST", "/api/auth/sign-in/social"),
        ("GET", "/api/auth/token"),
    ] {
        let response = h.fetch(method_name, route, &[], None).await.unwrap();
        assert_eq!(response.status, 403, "{route}");
        assert_eq!(
            body_json(&response)["code"],
            "UNSUPPORTED_AUTH_OPERATION",
            "{route}"
        );
        assert!(
            h.requests(route).await.is_empty(),
            "{route} reached the server"
        );
    }
}

#[tokio::test]
async fn other_urls_are_forbidden() {
    let h = Harness::new().await;
    for url in ["/other", "/apix/thing"] {
        let response = h.fetch("GET", url, &[], None).await.unwrap();
        assert_eq!(response.status, 403);
        assert_eq!(body_json(&response)["code"], "FORBIDDEN_URL");
    }
    let foreign = h
        .bridge
        .fetch(
            "main",
            BridgeRequest {
                id: 2,
                url: "https://evil.example/api/x".into(),
                method: "GET".into(),
                headers: vec![],
                body: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(foreign.status, 403);
}

#[tokio::test]
async fn api_calls_get_the_bearer_and_app_headers_but_not_the_pages_credentials() {
    let h = Harness::new().await;
    h.sign_in().await;
    Mock::given(method("GET"))
        .and(path("/api/devices"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "tracking=1")
                .insert_header("set-auth-token", "should-not-leak")
                .insert_header("x-request-id", "r1")
                .set_body_json(json!([{ "id": "device-from-rust" }])),
        )
        .mount(&h.server)
        .await;

    let response = h
        .fetch(
            "GET",
            "/api/devices",
            &[
                ("authorization", "Bearer forged"),
                ("cookie", "better-auth.session_token=forged"),
                ("origin", "https://evil.example"),
                ("x-device-id", "forged-device"),
                ("sec-fetch-site", "cross-site"),
                ("accept", "application/json"),
            ],
            None,
        )
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert!(!has_header(&response, "set-cookie"));
    assert!(!has_header(&response, "set-auth-token"));
    assert!(has_header(&response, "x-request-id"));

    let sent = &h.requests("/api/devices").await[0];
    assert_eq!(sent.headers.get("authorization").unwrap(), "Bearer tok-1");
    assert_eq!(sent.headers.get("x-device-id").unwrap(), "device-from-rust");
    assert!(sent.headers.get("cookie").is_none());
    assert!(sent.headers.get("origin").is_none());
    assert!(sent.headers.get("sec-fetch-site").is_none());
}

#[tokio::test]
async fn an_app_header_added_after_startup_cannot_be_overridden() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/devices"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;
    // Unknown when the bridge is built, set by the time of the request.
    let known = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let headers: AppHeaders = {
        let known = known.clone();
        Arc::new(move || {
            let mut map = HeaderMap::new();
            if known.load(Ordering::SeqCst) {
                map.insert("x-tenant", HeaderValue::from_static("from-rust"));
            }
            map
        })
    };
    let uri = server.uri();
    let (bridge, _controller) = build_with_headers(&uri, &[&uri], None, headers);
    known.store(true, Ordering::SeqCst);

    bridge
        .fetch(
            "main",
            BridgeRequest {
                id: 1,
                url: format!("{uri}/api/devices"),
                method: "GET".into(),
                headers: vec![
                    ("X-Tenant".into(), "forged".into()),
                    ("accept".into(), "text/plain".into()),
                ],
                body: None,
            },
        )
        .await
        .unwrap();

    let sent = &server.received_requests().await.unwrap()[0];
    assert_eq!(sent.headers.get("x-tenant").unwrap(), "from-rust");
    assert_eq!(sent.headers.get("accept").unwrap(), "text/plain");
}

#[tokio::test]
async fn passthrough_auth_responses_are_scrubbed() {
    let h = Harness::new().await;
    h.sign_in().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/update-user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": true, "token": "leak", "url": "https://x", "redirect": true,
            "user": { "id": "u1", "accessToken": "leak" }
        })))
        .mount(&h.server)
        .await;
    let response = h
        .fetch(
            "POST",
            "/api/auth/update-user",
            &[],
            Some(BridgeBody::Text("{\"name\":\"N\"}".into())),
        )
        .await
        .unwrap();
    assert_eq!(
        body_json(&response),
        json!({ "status": true, "user": { "id": "u1" } })
    );
    assert_eq!(
        h.requests("/api/auth/update-user").await[0]
            .headers
            .get("authorization")
            .unwrap(),
        "Bearer tok-1"
    );
}

// rust-doctor: allow(rust_doctor::structure::duplicate_function_body) -- same shape as server_errors_pass_through, different endpoint and outcome
#[tokio::test]
async fn a_sign_in_without_a_session_passes_through_scrubbed() {
    let h = Harness::new().await;
    let response = h
        .post(
            "/api/auth/sign-up/email",
            ResponseTemplate::new(200)
                .set_body_json(json!({ "token": null, "user": { "id": "u2" } })),
        )
        .await;
    assert_eq!(body_json(&response), json!({ "user": { "id": "u2" } }));
    assert_eq!(h.controller.bearer_token().await, None);
}

#[tokio::test]
async fn server_errors_pass_through() {
    let h = Harness::new().await;
    let response = h
        .post(
            "/api/auth/sign-in/email-otp",
            ResponseTemplate::new(400)
                .set_body_json(json!({ "code": "INVALID_OTP", "message": "Invalid OTP" })),
        )
        .await;
    assert_eq!(response.status, 400);
    assert_eq!(body_json(&response)["code"], "INVALID_OTP");
}

#[tokio::test]
async fn unreadable_auth_responses_fail_closed() {
    let h = Harness::new().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/email-otp/send-verification-otp"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("<html>proxy error</html>")
                .insert_header("content-type", "text/html"),
        )
        .mount(&h.server)
        .await;
    let response = h
        .fetch(
            "POST",
            "/api/auth/email-otp/send-verification-otp",
            &[],
            Some(BridgeBody::Text("{}".into())),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 502);
    assert_eq!(body_json(&response)["code"], "BRIDGE_UNPARSEABLE");

    h.server.reset().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "gzip")
                .insert_header("content-type", "application/json")
                .set_body_bytes(vec![0x1f, 0x8b, 0, 0]),
        )
        .mount(&h.server)
        .await;
    let response = h
        .fetch(
            "POST",
            "/api/auth/email-otp/send-verification-otp",
            &[],
            Some(BridgeBody::Text("{}".into())),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 502);
}

#[tokio::test]
async fn oversized_bodies_are_refused() {
    let h = Harness::new().await;
    let big = "x".repeat(MAX_REQUEST_BODY + 1);
    let response = h
        .fetch("POST", "/api/upload", &[], Some(BridgeBody::Text(big)))
        .await
        .unwrap();
    assert_eq!(response.status, 400);
    assert_eq!(body_json(&response)["code"], "INVALID_REQUEST");

    Mock::given(method("POST"))
        .and(path("/api/auth/update-user"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "blob": "y".repeat(MAX_AUTH_RESPONSE) })),
        )
        .mount(&h.server)
        .await;
    let response = h
        .fetch("POST", "/api/auth/update-user", &[], None)
        .await
        .unwrap();
    assert_eq!(response.status, 502);
    assert_eq!(body_json(&response)["code"], "BRIDGE_RESPONSE_TOO_LARGE");
}

#[tokio::test]
async fn binary_bodies_round_trip_as_base64() {
    let h = Harness::new().await;
    Mock::given(method("POST"))
        .and(path("/api/avatar"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/png")
                .set_body_bytes(vec![0x89, b'P', b'N', b'G']),
        )
        .mount(&h.server)
        .await;
    let response = h
        .fetch(
            "POST",
            "/api/avatar",
            &[],
            Some(BridgeBody::Base64(STANDARD.encode([0u8, 1, 2, 255]))),
        )
        .await
        .unwrap();
    assert_eq!(
        response.body,
        Some(BridgeBody::Base64(
            STANDARD.encode([0x89, b'P', b'N', b'G'])
        ))
    );
    assert_eq!(
        h.requests("/api/avatar").await[0].body,
        vec![0u8, 1, 2, 255]
    );
}

#[tokio::test]
async fn empty_responses_have_no_body() {
    let h = Harness::new().await;
    Mock::given(method("DELETE"))
        .and(path("/api/thing"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&h.server)
        .await;
    let response = h.fetch("DELETE", "/api/thing", &[], None).await.unwrap();
    assert_eq!(response.status, 204);
    assert_eq!(response.body, None);
}

#[tokio::test]
async fn requests_can_be_aborted() {
    let h = Harness::new().await;
    Mock::given(method("GET"))
        .and(path("/api/slow"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .mount(&h.server)
        .await;
    let bridge = h.bridge.clone();
    let url = h.url("/api/slow");
    let request = tokio::spawn(async move {
        bridge
            .fetch(
                "main",
                BridgeRequest {
                    id: 42,
                    url,
                    method: "GET".into(),
                    headers: vec![],
                    body: None,
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.bridge.cancel("main", 42);
    assert!(matches!(request.await.unwrap(), Err(Error::Aborted)));
}

#[tokio::test]
async fn network_failures_reject_like_fetch() {
    // A port nothing listens on.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let uri = format!("http://127.0.0.1:{port}");
    let (bridge, _) = build(&uri);
    let result = bridge
        .fetch(
            "main",
            BridgeRequest {
                id: 3,
                url: format!("{uri}/api/devices"),
                method: "GET".into(),
                headers: vec![],
                body: None,
            },
        )
        .await;
    assert!(matches!(result, Err(Error::Network(_))));
}

#[tokio::test]
async fn disallowed_methods_are_refused() {
    let h = Harness::new().await;
    let response = h.fetch("TRACE", "/api/devices", &[], None).await.unwrap();
    assert_eq!(response.status, 400);
}

// Streaming (`fetch_stream`).

/// A one-connection HTTP server: answers with a chunked `text/event-stream`
/// body, sending each chunk after its delay, and ends the body unless
/// `hold_open`. Reports the raw request head and when the client hangs up.
struct StreamServer {
    uri: String,
    request: oneshot::Receiver<String>,
    closed: oneshot::Receiver<()>,
}

async fn stream_server(chunks: Vec<(u64, &'static str)>, hold_open: bool) -> StreamServer {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    let (request_tx, request) = oneshot::channel();
    let (closed_tx, closed) = oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut buf = [0u8; 4096];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => head.extend_from_slice(&buf[..n]),
            }
        }
        let _ = request_tx.send(String::from_utf8_lossy(&head).into_owned());
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nx-stream: yes\r\n\
                  set-cookie: sid=secret\r\ntransfer-encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
        for (delay, data) in chunks {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let frame = format!("{:x}\r\n{data}\r\n", data.len());
            if socket.write_all(frame.as_bytes()).await.is_err() {
                let _ = closed_tx.send(());
                return;
            }
        }
        if !hold_open {
            let _ = socket.write_all(b"0\r\n\r\n").await;
        }
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = closed_tx.send(());
    });
    StreamServer {
        uri,
        request,
        closed,
    }
}

fn collector() -> (
    StreamSink,
    tokio::sync::mpsc::UnboundedReceiver<StreamEvent>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    (Box::new(move |event| tx.send(event).is_ok()), rx)
}

fn stream_request(id: u32, url: String) -> BridgeRequest {
    BridgeRequest {
        id,
        url,
        method: "GET".into(),
        headers: vec![],
        body: None,
    }
}

impl Harness {
    /// Auth on the mock server, plus an app API at `api_origin`.
    async fn with_api(api_origin: &str, stream_idle_timeout: Option<Duration>) -> Self {
        let server = MockServer::start().await;
        let uri = server.uri();
        let (bridge, controller) = build_with(&uri, &[&uri, api_origin], stream_idle_timeout);
        Self {
            server,
            bridge,
            controller,
        }
    }
}

async fn next(rx: &mut tokio::sync::mpsc::UnboundedReceiver<StreamEvent>) -> StreamEvent {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a stream event")
        .expect("the stream is still open")
}

#[tokio::test]
async fn api_bodies_stream_chunk_by_chunk_with_the_token() {
    let mut api = stream_server(vec![(0, "data: a\n\n"), (300, "data: b\n\n")], false).await;
    let h = Harness::with_api(&api.uri, None).await;
    h.sign_in().await;
    let (sink, mut rx) = collector();

    let head = h
        .bridge
        .fetch_stream(
            "main",
            stream_request(1, format!("{}/api/chat", api.uri)),
            sink,
        )
        .await
        .unwrap();
    assert!(head.streamed);
    assert_eq!(head.status, 200);
    assert_eq!(head.body, None);
    assert!(has_header(&head, "x-stream"));
    assert!(!has_header(&head, "set-cookie"));

    // The first chunk arrives before the server has written the second.
    let first = tokio::time::timeout(Duration::from_millis(250), rx.recv())
        .await
        .expect("the first chunk, before the second is sent");
    assert_eq!(first, Some(StreamEvent::Chunk(b"data: a\n\n".to_vec())));
    assert_eq!(
        next(&mut rx).await,
        StreamEvent::Chunk(b"data: b\n\n".to_vec())
    );
    assert_eq!(next(&mut rx).await, StreamEvent::End);

    let request = (&mut api.request).await.unwrap().to_ascii_lowercase();
    assert!(request.contains("authorization: bearer tok-1"));
}

#[tokio::test]
async fn a_stream_may_run_longer_than_the_request_timeout() {
    // The harness client times out after 2 s; this body takes 2.4 s.
    let api = stream_server(vec![(0, "1"), (1200, "2"), (1200, "3")], false).await;
    let h = Harness::with_api(&api.uri, None).await;
    let (sink, mut rx) = collector();
    h.bridge
        .fetch_stream(
            "main",
            stream_request(1, format!("{}/api/chat", api.uri)),
            sink,
        )
        .await
        .unwrap();
    for expected in ["1", "2", "3"] {
        assert_eq!(next(&mut rx).await, StreamEvent::Chunk(expected.into()));
    }
    assert_eq!(next(&mut rx).await, StreamEvent::End);
}

#[tokio::test]
async fn an_idle_stream_fails_after_the_idle_timeout() {
    let api = stream_server(vec![(0, "data: a\n\n")], true).await;
    let h = Harness::with_api(&api.uri, Some(Duration::from_secs(1))).await;
    let (sink, mut rx) = collector();
    h.bridge
        .fetch_stream(
            "main",
            stream_request(1, format!("{}/api/chat", api.uri)),
            sink,
        )
        .await
        .unwrap();
    assert_eq!(
        next(&mut rx).await,
        StreamEvent::Chunk(b"data: a\n\n".to_vec())
    );
    match next(&mut rx).await {
        StreamEvent::Error { code, message } => {
            assert_eq!(code, "NETWORK");
            assert!(message.contains("no data for 1 seconds"), "{message}");
        }
        other => panic!("expected an error, got {other:?}"),
    }
    // The bridge hangs up on the server.
    tokio::time::timeout(Duration::from_secs(5), api.closed)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn cancel_stops_a_running_stream_and_closes_the_connection() {
    let api = stream_server(vec![(0, "data: a\n\n")], true).await;
    let h = Harness::with_api(&api.uri, None).await;
    let (sink, mut rx) = collector();
    h.bridge
        .fetch_stream(
            "main",
            stream_request(7, format!("{}/api/chat", api.uri)),
            sink,
        )
        .await
        .unwrap();
    assert_eq!(
        next(&mut rx).await,
        StreamEvent::Chunk(b"data: a\n\n".to_vec())
    );

    h.bridge.cancel("main", 7);
    tokio::time::timeout(Duration::from_secs(5), api.closed)
        .await
        .unwrap()
        .unwrap();
    // No end or error event after a cancel: the webview already knows.
    assert_eq!(rx.recv().await, None);
}

#[tokio::test]
async fn a_stream_stops_when_nobody_listens() {
    let api = stream_server(vec![(0, "1"), (100, "2")], true).await;
    let h = Harness::with_api(&api.uri, None).await;
    let sink: StreamSink = Box::new(|_| false);
    h.bridge
        .fetch_stream(
            "main",
            stream_request(1, format!("{}/api/chat", api.uri)),
            sink,
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), api.closed)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn auth_routes_are_never_streamed() {
    let h = Harness::new().await;
    let (sink, mut rx) = collector();
    let response = h
        .bridge
        .fetch_stream(
            "main",
            stream_request(1, h.url("/api/auth/get-session")),
            sink,
        )
        .await
        .unwrap();
    assert!(!response.streamed);
    assert_eq!(body_json(&response), Value::Null);
    assert_eq!(rx.recv().await, None);
}

#[tokio::test]
async fn bodiless_api_responses_are_not_streamed() {
    let h = Harness::new().await;
    Mock::given(method("DELETE"))
        .and(path("/api/things/1"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&h.server)
        .await;
    let (sink, _rx) = collector();
    let response = h
        .bridge
        .fetch_stream(
            "main",
            BridgeRequest {
                method: "DELETE".into(),
                ..stream_request(1, h.url("/api/things/1"))
            },
            sink,
        )
        .await
        .unwrap();
    assert_eq!(response.status, 204);
    assert!(!response.streamed);
    assert_eq!(response.body, None);
}

#[tokio::test]
async fn streams_still_refuse_urls_outside_the_allowlist() {
    let h = Harness::new().await;
    let (sink, _rx) = collector();
    let response = h
        .bridge
        .fetch_stream(
            "main",
            stream_request(1, "https://elsewhere.example.com/api/chat".into()),
            sink,
        )
        .await
        .unwrap();
    assert_eq!(response.status, 403);
    assert_eq!(body_json(&response)["code"], "FORBIDDEN_URL");
}

#[tokio::test]
async fn cancel_only_reaches_the_window_that_sent_the_request() {
    let h = Harness::new().await;
    Mock::given(method("GET"))
        .and(path("/api/slow"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .mount(&h.server)
        .await;
    let bridge = h.bridge.clone();
    let url = h.url("/api/slow");
    let request = tokio::spawn(async move { bridge.fetch("main", stream_request(42, url)).await });
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Another window's request 42 is a different request.
    h.bridge.cancel("settings", 42);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!request.is_finished());

    h.bridge.cancel("main", 42);
    assert!(matches!(request.await.unwrap(), Err(Error::Aborted)));
}
