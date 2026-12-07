//! Crash minimization: the smallest input this search can find that still
//! crashes with the same signature (kind and PC).
//!
//! Two passes, both bounded by an execution budget: delete chunks, halving
//! the chunk size down to one byte (as AFL's `afl-tmin` does), then replace
//! each remaining byte with zero where that keeps the crash. Every candidate
//! is executed in the emulator; nothing is assumed.

use crate::harness::{CrashSignature, ExecStatus, FuzzTarget};
use anyhow::Result;

/// Returns the minimized input and the executions spent.
pub fn minimize<T: FuzzTarget>(
    harness: &mut T,
    input: &[u8],
    signature: &CrashSignature,
    budget: u64,
) -> Result<(Vec<u8>, u64)> {
    let mut spent = 0u64;
    let mut current = input.to_vec();
    let crashes = |harness: &mut T, candidate: &[u8], spent: &mut u64| -> Result<bool> {
        *spent += 1;
        Ok(matches!(harness.exec(candidate)?, ExecStatus::Crash(s) if s == *signature))
    };

    let mut chunk = (current.len() / 2).max(1);
    loop {
        let mut at = 0;
        while at < current.len() && spent < budget {
            let end = (at + chunk).min(current.len());
            let mut candidate = current[..at].to_vec();
            candidate.extend_from_slice(&current[end..]);
            if crashes(harness, &candidate, &mut spent)? {
                current = candidate;
            } else {
                at += chunk;
            }
        }
        if chunk == 1 || spent >= budget {
            break;
        }
        chunk /= 2;
    }

    for at in 0..current.len() {
        if spent >= budget {
            break;
        }
        if current[at] == 0 {
            continue;
        }
        let mut candidate = current.clone();
        candidate[at] = 0;
        if crashes(harness, &candidate, &mut spent)? {
            current = candidate;
        }
    }
    Ok((current, spent))
}
