//! What a provider cannot do to Fission: the negative controls of RFC 0001
//! section 10, and the caps of sections 6.4 and 6.5.

mod common;

use common::{Stub, stub, stub_with};
use fission_provider::{CallError, ErrorClass, ProviderError, Session};
use serde_json::json;
use std::time::{Duration, Instant};

fn start(stub: &Stub) -> Session {
    Session::start(&stub.manifest, &stub.options).expect("start")
}

/// The error of a call that broke the provider or timed out.
fn broken(session: &mut Session, method: &str) -> ProviderError {
    match session.call(method, json!({})) {
        Err(CallError::Broken(error)) => error,
        other => panic!("`{method}` answered {other:?}"),
    }
}

fn refused_start(stub: &Stub) -> ProviderError {
    match Session::start(&stub.manifest, &stub.options) {
        Ok(_) => panic!("the provider was accepted"),
        Err(error) => error,
    }
}

/// Nothing works after a violation, and saying so does not wait.
fn assert_dead(session: &mut Session) {
    let error = broken(session, "echo");
    assert_eq!(error.code, "transport");
    assert_eq!(error.class, ErrorClass::Failed);
}

#[test]
fn an_oversized_frame_ends_the_session() {
    let stub = stub("ok");
    let mut session = start(&stub);
    let error = broken(&mut session, "big");
    assert_eq!(error.code, "resource_exhausted");
    assert_dead(&mut session);
}

#[test]
fn a_session_past_its_byte_budget_ends() {
    let mut stub = stub("ok");
    stub.options.max_total_bytes = 2000;
    let mut session = start(&stub);
    let payload = json!({"filler": "x".repeat(1800)});
    let error = match session.call("echo", payload) {
        Err(CallError::Broken(error)) => error,
        other => panic!("{other:?}"),
    };
    assert_eq!(error.code, "resource_exhausted");
}

#[test]
fn a_request_larger_than_the_provider_accepts_is_not_sent() {
    // The stub accepts 4096 bytes a frame.
    let stub = stub("ok");
    let mut session = start(&stub);
    match session.call("echo", json!({"filler": "x".repeat(8192)})) {
        Err(CallError::Remote(error)) => assert_eq!(error.code, "resource_exhausted"),
        other => panic!("{other:?}"),
    }
    session
        .call("echo", json!({}))
        .expect("the session goes on");
}

#[test]
fn a_hang_is_cancelled_then_killed() {
    let mut stub = stub("ok");
    stub.options.timeouts.request = Some(Duration::from_millis(300));
    stub.options.timeouts.cancel_grace = Duration::from_millis(300);
    let mut session = start(&stub);
    let error = broken(&mut session, "deaf");
    assert_eq!(error.code, "timeout");
    assert_dead(&mut session);
}

#[test]
fn an_event_poll_is_given_its_wait_on_top_of_the_deadline() {
    let mut stub = stub("ok");
    stub.options.timeouts.request = Some(Duration::from_secs(1));
    stub.options.timeouts.cancel_grace = Duration::from_millis(100);
    let mut session = start(&stub);
    let result = session
        .call("debug.events.poll", json!({"timeout_ms": 2000}))
        .expect("the poll");
    assert_eq!(result, json!({"event": null}));
}

#[test]
fn a_cancel_answered_in_time_keeps_the_session() {
    let mut stub = stub("ok");
    stub.options.timeouts.request = Some(Duration::from_millis(300));
    let mut session = start(&stub);
    let error = broken(&mut session, "slow");
    assert_eq!(error.code, "timeout");
    assert_eq!(error.class, ErrorClass::Failed);
    assert!(error.stderr_tail.contains("taking my time"), "{error}");
    session
        .call("echo", json!({}))
        .expect("the session goes on");
}

#[test]
fn a_crash_mid_request_carries_the_stderr_tail() {
    let stub = stub("ok");
    let mut session = start(&stub);
    let error = broken(&mut session, "crash");
    assert_eq!(error.code, "transport");
    assert!(error.stderr_tail.contains("going down"), "{error}");
    assert_dead(&mut session);
}

#[test]
fn noise_on_stdout_is_a_violation() {
    let stub = stub("ok");
    let mut session = start(&stub);
    let error = broken(&mut session, "noise");
    assert_eq!(error.code, "transport");
    assert!(error.message.contains("starting up"), "{error}");
}

#[test]
fn excess_notifications_are_counted() {
    let stub = stub("ok");
    let mut session = start(&stub);
    session.call("flood", json!({})).expect("flood");
    assert!(session.provenance().notifications_dropped > 0);
}

#[test]
fn a_request_from_the_provider_is_refused() {
    let stub = stub("ok");
    let mut session = start(&stub);
    let reply = session.call("ask", json!({})).expect("ask");
    assert_eq!(reply["id"], 77);
    assert_eq!(reply["error"]["code"], "unsupported");
}

#[test]
fn an_unknown_parameter_is_the_callees_error() {
    let stub = stub("ok");
    let mut session = start(&stub);
    match session.call("bad", json!({"verify": true})) {
        Err(CallError::Remote(error)) => assert_eq!(error.code, "invalid_params"),
        other => panic!("{other:?}"),
    }
    session
        .call("echo", json!({}))
        .expect("the session goes on");
}

#[test]
fn a_v0_only_peer_is_refused() {
    let error = refused_start(&stub("v0"));
    assert_eq!(error.class, ErrorClass::Unavailable);
    assert_eq!(error.code, "version_mismatch");
}

#[test]
fn namespaces_that_differ_from_the_manifest_are_refused() {
    let error = refused_start(&stub("other-namespace"));
    assert_eq!(error.class, ErrorClass::Unavailable);
    assert!(error.message.contains("prove"), "{error}");
}

#[test]
fn no_hello_in_time_is_unavailable() {
    let mut stub = stub("silent-hello");
    stub.options.timeouts.handshake = Duration::from_millis(500);
    let error = refused_start(&stub);
    assert_eq!(error.class, ErrorClass::Unavailable);
    assert_eq!(error.code, "timeout");
}

#[test]
fn a_digest_mismatch_starts_nothing() {
    let stub = stub_with("ok", |manifest| manifest["sha256"] = json!("0".repeat(64)));
    let error = refused_start(&stub);
    assert_eq!(error.code, "permission_denied");
    assert!(
        !stub.options.cache_dir.exists(),
        "it got as far as starting"
    );
}

#[test]
fn the_first_failure_is_the_one_reported_later() {
    let stub = stub("ok");
    let mut session = start(&stub);
    session.call("noise-after", json!({})).expect("call");
    // Whoever waits for a notification sees it first, and may drop it.
    let first = session
        .next_notification(Duration::from_secs(30))
        .expect_err("not a protocol line");
    assert!(first.message.contains("lost the target"), "{first}");
    let later = broken(&mut session, "echo");
    assert!(later.message.contains("lost the target"), "{later}");
    assert_eq!(later.code, "transport");
}

#[test]
fn a_provider_that_ignores_shutdown_is_killed() {
    let mut stub = stub("ignore-shutdown");
    stub.options.timeouts.shutdown_grace = Duration::from_millis(300);
    let mut session = start(&stub);
    let started = Instant::now();
    match session.shutdown() {
        Err(CallError::Broken(error)) => assert_eq!(error.code, "timeout"),
        other => panic!("{other:?}"),
    }
    // Well under the stub's own minute of ignoring end of input.
    assert!(started.elapsed() < Duration::from_secs(30));
}

#[test]
fn stops_nobody_reads_end_the_session_before_the_byte_budget() {
    let stub = stub("ok");
    let mut session = start(&stub);
    let error = broken(&mut session, "stop-forever");
    assert_eq!(error.code, "resource_exhausted");
    assert!(error.message.contains("unread"), "{error}");
    assert_dead(&mut session);
}

#[test]
fn requests_from_a_provider_that_reads_no_answers_end_the_session() {
    let stub = stub("ok");
    let mut session = start(&stub);
    let error = broken(&mut session, "ask-forever");
    assert_eq!(error.code, "resource_exhausted");
    assert!(error.message.contains("does not read"), "{error}");
    assert_dead(&mut session);
}

/// Each window of the rate cap would add its thousand.
#[test]
fn unread_notifications_are_bounded_and_a_stop_still_gets_through() {
    let stub = stub("ok");
    let mut session = start(&stub);
    for _ in 0..3 {
        session.call("flood", json!({})).expect("flood");
        std::thread::sleep(Duration::from_millis(1100));
    }
    session.call("continue", json!({})).expect("continue");
    // The stop follows that answer; the next one makes sure it was read.
    session.call("echo", json!({})).expect("echo");
    let mut queued = Vec::new();
    while let Some(notification) = session.queued_notification() {
        queued.push(notification.method);
    }
    assert!(queued.len() <= 1024, "{} are queued", queued.len());
    assert_eq!(queued.last().map(String::as_str), Some("debug.stopped"));
    assert!(session.provenance().notifications_dropped >= 3 * 1500 - 1024);
}

/// A stub that can open sockets: on Windows that takes `SystemRoot`.
fn stub_with_helper() -> Stub {
    stub_with("ok", |manifest| {
        manifest["permissions"] = json!({"env": ["SystemRoot"]});
    })
}

fn helper_answers(port: u16) -> bool {
    std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
}

fn start_helper(session: &mut Session) -> u16 {
    let port = session.call("helper", json!({})).expect("helper");
    let port = port.as_u64().and_then(|port| u16::try_from(port).ok());
    let port = port.expect("a port");
    assert!(helper_answers(port));
    port
}

#[test]
fn killing_a_provider_ends_what_it_started() {
    let mut stub = stub_with_helper();
    stub.options.timeouts.cancel_grace = Duration::from_millis(300);
    for dropped in [false, true] {
        stub.options.timeouts.request = Some(Duration::from_secs(30));
        let mut session = start(&stub);
        let port = start_helper(&mut session);
        if dropped {
            drop(session);
        } else {
            broken(&mut session, "crash");
        }
        // It would live for a minute.
        let until = Instant::now() + Duration::from_secs(20);
        while helper_answers(port) {
            assert!(Instant::now() < until, "the helper outlived its provider");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// A provider that ended on its own may have left a target it launched and
/// released: that is not Fission's to kill.
#[test]
fn a_clean_shutdown_leaves_what_the_provider_left() {
    use std::io::Write as _;
    let stub = stub_with_helper();
    let mut session = start(&stub);
    let port = start_helper(&mut session);
    session.shutdown().expect("shutdown");
    drop(session);
    let mut helper = std::net::TcpStream::connect(("127.0.0.1", port)).expect("still running");
    helper.write_all(b"q").expect("end the helper");
}

#[test]
fn provider_text_cannot_drive_the_terminal() {
    let error = ProviderError {
        provider: "stub".to_string(),
        class: ErrorClass::Failed,
        code: "target".to_string(),
        message: "a\u{1b}]0;title\u{7}b\u{9b}2J".to_string(),
        stderr_tail: "one\n\ttwo\u{1b}[2J".to_string(),
    };
    let remote = CallError::Remote(fission_plugin_protocol::Error::new("target", "\u{1b}[2J"));
    for text in [error.to_string(), remote.to_string()] {
        assert!(
            !text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\t')),
            "{text:?}"
        );
        assert!(text.contains("\\u{1b}"), "{text}");
    }
    assert!(error.to_string().contains("one\n\ttwo"), "{error}");
}
