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
