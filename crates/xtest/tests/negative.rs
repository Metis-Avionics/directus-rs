//! Negative-case suite — the harness's own failure paths are loud and typed
//! (testing-discipline mandate): malformed fixtures, missing servers, garbage
//! responses and bad tokens must all surface as [`HarnessError`] variants, and
//! nothing may panic across the harness API.

use directus_xtest::fixture::load_fixtures;
use directus_xtest::http::{self, RequestFrame};
use directus_xtest::{HarnessError, HarnessResult};
use std::path::PathBuf;

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xtest-negative-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn write_fixture(dir: &std::path::Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, text).expect("write fixture");
    path
}

// ── malformed fixture files → typed Fixture errors ──────────────

#[test]
fn malformed_fixture_json_is_a_typed_error_with_the_file_named() {
    let dir = scratch_dir("malformed");
    write_fixture(&dir, "broken", "{ not json");
    match load_fixtures(&dir) {
        Err(HarnessError::Fixture { fixture, .. }) => {
            assert!(fixture.contains("broken.json"), "{fixture:?}");
        }
        other => panic!("expected typed Fixture error, got {other:?}"),
    }
}

#[test]
fn structurally_invalid_fixtures_are_rejected_loudly() {
    let dir = scratch_dir("invalid-shape");
    write_fixture(
        &dir,
        "bad_method",
        r#"{"id":"bad_method","surface":"envelope","doc":"x","method":"PUT","path":"/i","auth":"admin"}"#,
    );
    write_fixture(
        &dir,
        "bad_query",
        r#"{"id":"bad_query","surface":"envelope","doc":"x","method":"GET","path":"/i","query":"fields=* x","auth":"admin"}"#,
    );
    write_fixture(
        &dir,
        "bad_auth",
        r#"{"id":"bad_auth","surface":"envelope","doc":"x","method":"GET","path":"/i","auth":"root"}"#,
    );
    write_fixture(
        &dir,
        "bad_doc",
        r#"{"id":"bad_doc","surface":"envelope","doc":"  ","method":"GET","path":"/i","auth":"admin"}"#,
    );
    write_fixture(
        &dir,
        "bad_body",
        r#"{"id":"bad_body","surface":"envelope","doc":"x","method":"POST","path":"/i","body":"nope","auth":"admin"}"#,
    );
    match load_fixtures(&dir) {
        Err(HarnessError::Fixture { fixture, message }) => {
            // The FIRST file (sorted) fails first — any is fine, they're all loud.
            assert!(!fixture.is_empty() && !message.is_empty());
        }
        other => panic!("expected typed Fixture error, got {other:?}"),
    }
}

#[test]
fn duplicate_fixture_ids_fail_the_matrix_load() {
    let dir = scratch_dir("dup");
    let text = r#"{"id":"same_id","surface":"envelope","doc":"x","method":"GET","path":"/i","auth":"admin"}"#;
    write_fixture(&dir, "same_id", text);
    write_fixture(&dir, "same_id_two_files_one_id", text);
    match load_fixtures(&dir) {
        Err(HarnessError::Fixture { message, .. }) => {
            assert!(message.contains("duplicate fixture ids"), "{message}");
        }
        other => panic!("expected duplicate-id failure, got {other:?}"),
    }
}

#[test]
fn empty_fixture_dir_is_a_layout_error() {
    let dir = scratch_dir("empty");
    match load_fixtures(&dir) {
        Err(HarnessError::Layout { message }) => {
            assert!(message.contains("no fixtures found"), "{message}");
        }
        other => panic!("expected Layout error, got {other:?}"),
    }
}

// ── missing/garbage server → typed errors ───────────────────────

#[test]
fn connection_to_a_closed_port_is_typed_connect() {
    // Hold a port, learn its number, drop it — guaranteed closed socket.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    match http::dispatch(
        &format!("127.0.0.1:{port}"),
        &RequestFrame::get("/server/ping"),
        1,
    ) {
        Err(HarnessError::Connect { .. }) => {}
        other => panic!("expected Connect, got {other:?}"),
    }
}

#[test]
fn garbage_http_response_is_a_typed_error_not_a_panic() {
    // Server sends bytes that are not HTTP: must surface as a typed failure
    // (the byte-level parse matrix itself is covered in src/http.rs unit
    // tests; this proves the network path is loud too).
    run_stub(
        || b"not a response at all".to_vec(),
        |result| match result {
            Err(HarnessError::BadResponse { .. }) | Err(HarnessError::Io { .. }) => {}
            other => panic!("expected typed BadResponse/Io, got {other:?}"),
        },
    );
}

#[test]
fn truncated_status_line_is_a_typed_bad_response() {
    // Valid header terminator, garbage first line: parse-level error.
    run_stub(
        || b"NONSENSE\r\n\r\n{\"x\":1}".to_vec(),
        |result| match result {
            Err(HarnessError::BadResponse { message, .. }) => {
                assert!(message.contains("unparseable status line"), "{message}");
            }
            other => panic!("expected BadResponse, got {other:?}"),
        },
    );
}

/// Bind an ephemeral listener, accept one connection, drain the client request
/// (so closing never RSTs unread data into the client's read), write `canned`,
/// flush, then FIN via `shutdown(Write)`.
fn run_stub(
    response: impl FnOnce() -> Vec<u8> + Send + 'static,
    assert: impl FnOnce(HarnessResult<http::Response>),
) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(150)));
            let mut sink = [0u8; 8192];
            let mut drained = 0;
            while drained < sink.len() {
                match stream.read(&mut sink[drained..]) {
                    Ok(0) => break,
                    Ok(n) => drained += n,
                    Err(_) => break, // read timeout: request fully drained
                }
            }
            let _ = stream.write_all(&response());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    });
    let result = http::dispatch(&addr, &RequestFrame::get("/server/ping"), 5);
    handle.join().unwrap();
    assert(result);
}

#[test]
fn non_utf8_bodies_are_refused_not_guessed() {
    run_stub(
        || b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n\xfe\xff".to_vec(),
        |result| match result {
            Err(HarnessError::NonUtf8Body { n: 2, .. }) => {}
            other => panic!("expected NonUtf8Body(2), got {other:?}"),
        },
    );
}

#[test]
fn a_missing_candidate_in_shadow_is_a_loud_refusal_not_equality() {
    // diff_one with no rust_addr must record a typed config error on the row.
    let fixture = directus_xtest::fixture::Fixture {
        id: "no_candidate".to_owned(),
        surface: "envelope".to_owned(),
        doc: "negative".to_owned(),
        method: "GET".to_owned(),
        path: "/server/ping".to_owned(),
        query: String::new(),
        body: None,
        auth: "anonymous".to_owned(),
        expect: None,
    };
    let row = directus_xtest::shadow::diff_one(&fixture, "127.0.0.1:2", None, None);
    assert!(
        row.errors
            .iter()
            .any(|error| error.contains("--rust-url is required")),
        "{:?}",
        row.errors
    );
    assert!(row.verdict.is_none(), "no candidate must never be Equal");
}

// ── bad tokens → the concrete bearer frame ──────────────────────

#[test]
fn bad_token_role_uses_the_dedicated_rejected_token() {
    let fixture = directus_xtest::fixture::Fixture {
        id: "bad_token_role".to_owned(),
        surface: "auth".to_owned(),
        doc: "negative".to_owned(),
        method: "GET".to_owned(),
        path: "/items/blog_posts".to_owned(),
        query: String::new(),
        body: None,
        auth: "bad-token".to_owned(),
        expect: None,
    };
    let frame = directus_xtest::capture::frame_for(&fixture, Some("real-admin-token")).unwrap();
    assert!(
        frame
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("authorization")
                && value.ends_with("xtest-not-a-real-token")),
        "bad-token fixture must not send the admin token: {frame:?}"
    );
}

#[test]
fn golden_load_failures_are_typed_layout_errors() {
    let dir = scratch_dir("golden-load");
    std::fs::write(dir.join("nope.json"), "{bad json").unwrap();
    match directus_xtest::capture::Golden::load(&dir.join("nope.json")) {
        Err(HarnessError::Layout { message }) => assert!(!message.is_empty()),
        other => panic!("expected Layout, got {other:?}"),
    }
}

#[test]
fn error_code_extraction_handles_real_envelopes() {
    assert_eq!(
        directus_xtest::capture::error_code(
            r#"{"errors":[{"message":"m","extensions":{"code":"FORBIDDEN"}}]}"#
        ),
        Some("FORBIDDEN".to_owned())
    );
    assert_eq!(directus_xtest::capture::error_code(r#"{"data":[]}"#), None);
    assert_eq!(directus_xtest::capture::error_code("garbage"), None);
}
