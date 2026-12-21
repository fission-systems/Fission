use super::contracts::*;
use super::*;

mod consumer_classifiers;
mod consumer_proofs;
mod inline_policy;
mod popcount_parity;
mod predicate_proofs;
mod stability_classifiers;
mod stability_proofs;

#[cfg(test)]
#[path = "same_block_tests.rs"]
mod tests;
