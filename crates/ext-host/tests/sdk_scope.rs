//! The SDK scope battery — fork-case mirror of the sandbox generator suites
//! (`api/src/extensions/lib/sandbox/sdk/generators/request.test.ts`,
//! `log.ts`, `sleep.ts`, `utils/assert-url-is-in-scope.test.ts`). Error
//! strings are byte-exact; the method grant is case-sensitive (fork
//! fidelity); negative sleeps are weightless (v1 clamp, pinned here).

use serde_json::{Value, json};

use directus_ext_host::parity::{
    ParityApi, ParityError, RequestOutcome, RequestTransport, ScopedRequest, TransportError,
};
use directus_ext_host::scope::{RequestMethod, RequestScope, SandboxScope, UrlScope};

/// Grant everything (log/sleep + all-method request over one url scope).
fn full_scope() -> SandboxScope {
    SandboxScope {
        request: Some(RequestScope {
            urls: vec![UrlScope::new("https://allowed.example/**")],
            methods: vec![
                RequestMethod::Get,
                RequestMethod::Post,
                RequestMethod::Patch,
                RequestMethod::Put,
                RequestMethod::Delete,
            ],
        }),
        log: true,
        sleep: true,
    }
}

fn log_error<T>(outcome: Result<T, ParityError>) -> String {
    match outcome {
        Err(ParityError::TypeError { message }) | Err(ParityError::Permission { message }) => {
            message
        }
        Ok(_) => panic!("expected an error, got success"),
    }
}

/// `log` — scope gate + argument gate at the fork's exact messages.
#[test]
fn log_denies_and_validates_like_the_fork() {
    let scope = full_scope();
    let api = ParityApi::new(&scope);
    api.log(&json!("hello")).expect("log granted to a string");
    assert_eq!(
        log_error(api.log(&json!(42))),
        "Log message has to be of type string"
    );
    assert_eq!(
        log_error(api.log(&Value::Null)),
        "Log message has to be of type string"
    );

    let mut denied = full_scope();
    denied.log = false;
    assert_eq!(
        log_error(ParityApi::new(&denied).log(&json!("hello"))),
        "No permission to access \"log\""
    );
}

/// `sleep` — scope gate, number gate, and the weightless clamp.
#[test]
fn sleep_denies_and_clamps_weightless() {
    let scope = full_scope();
    let api = ParityApi::new(&scope);
    assert_eq!(
        api.sleep_instruction(&json!(250))
            .expect("sleep granted")
            .milliseconds,
        250
    );
    // Negative/zero = weightless (v1 clamp; the fork rides node timers).
    assert_eq!(
        api.sleep_instruction(&json!(-1))
            .expect("clamps")
            .milliseconds,
        0
    );
    assert_eq!(
        api.sleep_instruction(&json!(0))
            .expect("clamps")
            .milliseconds,
        0
    );
    assert_eq!(
        log_error(api.sleep_instruction(&json!(true))),
        "Sleep milliseconds has to be of type number"
    );

    let mut denied = full_scope();
    denied.sleep = false;
    assert_eq!(
        log_error(ParityApi::new(&denied).sleep_instruction(&json!(250))),
        "No permission to access \"sleep\""
    );
}

/// Argument-type rejection order mirrors request.test.ts.
#[test]
fn request_argument_gates_are_fork_exact() {
    let scope = full_scope();
    let api = ParityApi::new(&scope);
    assert_eq!(
        log_error(api.request(&json!(42), None)),
        "Request url has to be of type string"
    );
    assert_eq!(
        log_error(api.request(&json!("https://allowed.example/p"), Some(&json!("GET")))),
        "Request options has to be of type object"
    );
    assert_eq!(
        log_error(api.request(
            &json!("https://allowed.example/p"),
            Some(&json!({ "method": 1 }))
        )),
        "Request method has to be of type string"
    );
    assert_eq!(
        log_error(api.request(
            &json!("https://allowed.example/p"),
            Some(&json!({ "body": 1 }))
        )),
        "Request body has to be of type string or object"
    );
    assert_eq!(
        log_error(api.request(
            &json!("https://allowed.example/p"),
            Some(&json!({ "headers": "Authorization: Bearer token" }))
        )),
        "Request headers has to be of type object"
    );
    // The fork's typeof-null quirk class: a null body passes (typeof null is
    // 'object'); null headers ride the absent shape in this port (the fork
    // would hand null to axios — quirk-row candidate, CONTRACT row).
    let null_body = api
        .request(
            &json!("https://allowed.example/p"),
            Some(&json!({ "body": Value::Null })),
        )
        .expect("null body rides the fork's typeof object");
    assert_eq!(null_body.body, None, "null body rides the absent shape");
    let null_headers = api
        .request(
            &json!("https://allowed.example/p"),
            Some(&json!({ "headers": Value::Null })),
        )
        .expect("null headers ride the absent shape (v1 decision)");
    assert!(null_headers.headers.is_empty());
}

/// Scope gates: no request scope at all → capability denial; granted scope
/// denies out-of-pattern urls BEFORE any transport work (fork: 'without
/// requesting it').
#[test]
fn request_scope_gates_fail_closed() {
    let scope = full_scope();
    let api = ParityApi::new(&scope);
    assert_eq!(
        log_error(api.request(&json!("https://blocked.example/path"), None)),
        "No permission to request \"https://blocked.example/path\""
    );

    let mut no_request = full_scope();
    no_request.request = None;
    assert_eq!(
        log_error(
            ParityApi::new(&no_request).request(&json!("https://allowed.example/path"), None)
        ),
        "No permission to access \"request\""
    );
    // The redirect-guard check re-rides the same gate.
    assert_eq!(
        log_error(api.assert_url_in_scope("https://blocked.example/next")),
        "No permission to request \"https://blocked.example/next\""
    );
}

/// Method grants: listed check is case-sensitive wire-spelling (fork
/// `permissions.methods.includes(methodCopied ?? 'GET')`), default GET is
/// checked like any other, unknown methods deny by grant.
#[test]
fn method_grants_are_case_sensitive_with_default_get() {
    let scope = full_scope();
    let api = ParityApi::new(&scope);
    let granted = api
        .request(
            &json!("https://allowed.example/path"),
            Some(&json!({ "method": "GET" })),
        )
        .expect("GET granted");
    assert_eq!(granted.method, RequestMethod::Get);

    // A scope WITHOUT DELETE (full_scope grants all five): the wire spelling
    // is denied by grant.
    let mut limited = full_scope();
    limited.request = Some(RequestScope {
        urls: vec![UrlScope::new("https://allowed.example/**")],
        methods: vec![RequestMethod::Get, RequestMethod::Post],
    });
    let limited_api = ParityApi::new(&limited);
    assert_eq!(
        log_error(limited_api.request(
            &json!("https://allowed.example/path"),
            Some(&json!({ "method": "DELETE" }))
        )),
        "No permission to use request method \"DELETE\""
    );
    // The case-sensitive fork shape: 'delete' is NOT the wire spelling.
    assert_eq!(
        log_error(limited_api.request(
            &json!("https://allowed.example/path"),
            Some(&json!({ "method": "delete" }))
        )),
        "No permission to use request method \"delete\""
    );
    assert_eq!(
        log_error(limited_api.request(
            &json!("https://allowed.example/path"),
            Some(&json!({ "method": "TRACE" }))
        )),
        "No permission to use request method \"TRACE\""
    );

    // Default GET when GET is NOT granted → deny (fork test row).
    let mut no_get = full_scope();
    no_get.request = Some(RequestScope {
        urls: vec![UrlScope::new("https://allowed.example/**")],
        methods: vec![RequestMethod::Post],
    });
    let outcome =
        log_error(ParityApi::new(&no_get).request(&json!("https://allowed.example/path"), None));
    assert_eq!(outcome, "No permission to use request method \"GET\"");
}

/// A granted request resolves into the transport-ready descriptor: raw url,
/// resolved method, allowed body shapes, copied headers.
#[test]
fn granted_requests_resolve_into_scoped_descriptors() {
    let scope = full_scope();
    let api = ParityApi::new(&scope);
    let options = json!({
        "method": "POST",
        "body": { "title": "Hello" },
        "headers": { "Authorization": "Bearer token" }
    });
    let scoped = api
        .request(&json!("https://allowed.example/path"), Some(&options))
        .expect("in-scope POST");
    assert_eq!(scoped.url, "https://allowed.example/path");
    assert_eq!(scoped.method, RequestMethod::Post);
    assert_eq!(scoped.body, Some(json!({ "title": "Hello" })));
    assert_eq!(
        scoped.headers.get("Authorization"),
        Some(&json!("Bearer token"))
    );
    // A string body rides too; with spaces (the fork encodes at ISSUE time,
    // not scope-check time — the descriptor carries the RAW url).
    let raw = api
        .request(&json!("https://allowed.example/path with spaces"), None)
        .expect("raw url in scope");
    assert_eq!(raw.url, "https://allowed.example/path with spaces");
    assert_eq!(raw.method, RequestMethod::Get, "options omit ⇒ default GET");
}

/// The transport seam: one StubTransport proves the descriptor→outcome copy
/// surface is ONLY {status, statusText, headers, data} (fork copy-out shape).
#[test]
fn transport_seam_copies_only_the_fork_response_shape() {
    struct Stub;
    impl directus_ext_host::parity::RequestTransport for Stub {
        fn execute(&self, _request: &ScopedRequest) -> Result<RequestOutcome, TransportError> {
            Ok(RequestOutcome {
                status: 200,
                status_text: "OK".to_string(),
                headers: [("content-type".to_string(), "text/plain".to_string())]
                    .into_iter()
                    .collect(),
                data: "response body".to_string(),
            })
        }
    }
    let scope = full_scope();
    let api = ParityApi::new(&scope);
    let scoped = api
        .request(&json!("https://allowed.example/path"), None)
        .expect("scoped");
    let outcome = Stub.execute(&scoped).expect("transport");
    assert_eq!(outcome.status, 200);
    assert_eq!(outcome.status_text, "OK");
    assert_eq!(outcome.data, "response body");
    // The JS surface shape (field order = the fork's copy-out literal).
    let js = outcome.to_js();
    assert_eq!(
        js.get("headers")
            .and_then(|h| h.get("content-type"))
            .and_then(Value::as_str),
        Some("text/plain")
    );
    assert_eq!(js.get("statusText").and_then(Value::as_str), Some("OK"));
}
