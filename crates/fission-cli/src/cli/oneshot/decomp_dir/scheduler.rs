//! Which file starts next, and on which thread.

use std::collections::{HashSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use super::super::rust_decomp::hooks::RenderGate;

/// The most binaries in flight: each holds a loaded program and its facts.
pub(crate) const MAX_FILES_IN_FLIGHT: usize = 4;

/// How often admission is looked at again when nothing finishes.
const TICK: Duration = Duration::from_millis(200);

/// Run `run` over every item of `work`, each on a thread of its own with
/// `stack_bytes` of stack and at most `cap` at once. The next item starts when
/// a slot is free, no render is waiting on `gate`, a permit is idle, and no
/// running item has its `key`; with nothing running, one always starts.
/// `tick` is called about every 200 ms. Results come back in the order of
/// `work`.
pub(crate) fn schedule<W: Send, R: Send>(
    work: Vec<W>,
    gate: &Arc<RenderGate>,
    cap: usize,
    key: impl Fn(&W) -> String,
    stack_bytes: usize,
    run: impl Fn(&W) -> R + Send + Sync,
    mut tick: impl FnMut(),
) -> Vec<R> {
    let mut results: Vec<Option<R>> = work.iter().map(|_| None).collect();
    let mut waiting: VecDeque<(usize, String, W)> = work
        .into_iter()
        .enumerate()
        .map(|(at, item)| (at, key(&item), item))
        .collect();
    let mut running: HashSet<String> = HashSet::new();
    let run = &run;
    std::thread::scope(|scope| {
        let (done, finished) = mpsc::channel();
        loop {
            while running.len() < cap.max(1) {
                let gate = gate.snapshot();
                if !running.is_empty() && (gate.waiting > 0 || gate.idle == 0) {
                    break;
                }
                let Some((at, key, item)) = waiting
                    .iter()
                    .position(|(_, key, _)| !running.contains(key))
                    .and_then(|next| waiting.remove(next))
                else {
                    break;
                };
                running.insert(key.clone());
                let done = done.clone();
                std::thread::Builder::new()
                    .name("decomp-dir-file".to_string())
                    .stack_size(stack_bytes)
                    .spawn_scoped(scope, move || {
                        let outcome = catch_unwind(AssertUnwindSafe(|| run(&item)));
                        // The receiver is gone only while another panic unwinds.
                        let _ = done.send((at, key, outcome));
                    })
                    .expect("cannot start a thread for the next file");
            }
            if running.is_empty() {
                break;
            }
            match finished.recv_timeout(TICK) {
                Ok((at, key, Ok(result))) => {
                    running.remove(&key);
                    results[at] = Some(result);
                }
                Ok((_, _, Err(panic))) => resume_unwind(panic),
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {}
            }
            tick();
        }
    });
    results.into_iter().flatten().collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;

    use super::*;

    const STACK: usize = 1 << 20;

    fn key(item: &usize) -> String {
        item.to_string()
    }

    #[test]
    fn the_scheduler_never_exceeds_its_cap_or_runs_one_key_twice() {
        let gate = RenderGate::new(8);
        let running = Mutex::new(HashSet::new());
        let peak = AtomicUsize::new(0);
        let done = schedule(
            (0..20).collect(),
            &gate,
            3,
            |item: &usize| (item % 5).to_string(),
            STACK,
            |item| {
                {
                    let mut running = running.lock().unwrap();
                    assert!(running.insert(item % 5), "one key twice");
                    peak.fetch_max(running.len(), Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(30));
                running.lock().unwrap().remove(&(item % 5));
                *item
            },
            || {},
        );
        assert_eq!(done, (0..20).collect::<Vec<_>>());
        assert_eq!(peak.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_second_file_starts_while_the_first_has_not_rendered() {
        let gate = RenderGate::new(2);
        let (started, second_started) = mpsc::channel();
        let second_started = Mutex::new(second_started);
        let done = schedule(
            vec![1, 2],
            &gate,
            MAX_FILES_IN_FLIGHT,
            key,
            STACK,
            |item| {
                if *item == 1 {
                    let second_started = second_started.lock().unwrap();
                    second_started.recv_timeout(Duration::from_secs(10)).is_ok()
                } else {
                    started.send(()).unwrap();
                    true
                }
            },
            || {},
        );
        assert_eq!(done, [true, true]);
    }

    #[test]
    fn no_file_starts_while_every_permit_is_out() {
        let gate = RenderGate::new(1);
        let permit = Mutex::new(gate.acquire());
        let second_ran = AtomicBool::new(false);
        let mut ticks = 0;
        let done = schedule(
            vec![1, 2],
            &gate,
            MAX_FILES_IN_FLIGHT,
            key,
            STACK,
            |item| {
                if *item == 1 {
                    std::thread::sleep(Duration::from_millis(700));
                    let early = second_ran.load(Ordering::SeqCst);
                    drop(permit.lock().unwrap().take());
                    early
                } else {
                    second_ran.store(true, Ordering::SeqCst);
                    false
                }
            },
            || ticks += 1,
        );
        assert_eq!(done, [false, false]);
        assert!(second_ran.load(Ordering::SeqCst));
        assert!(ticks >= 2, "{ticks}");
    }

    #[test]
    fn results_keep_the_order_of_the_work() {
        let gate = RenderGate::new(4);
        let done = schedule(
            vec![40, 1, 20, 5],
            &gate,
            MAX_FILES_IN_FLIGHT,
            |item: &u64| item.to_string(),
            STACK,
            |item| {
                std::thread::sleep(Duration::from_millis(*item));
                *item
            },
            || {},
        );
        assert_eq!(done, [40, 1, 20, 5]);
    }

    #[test]
    #[should_panic(expected = "boom")]
    fn a_panic_in_one_run_reaches_the_caller() {
        let gate = RenderGate::new(1);
        schedule(
            vec![1],
            &gate,
            MAX_FILES_IN_FLIGHT,
            key,
            STACK,
            |_| -> () { panic!("boom") },
            || {},
        );
    }
}
