//! Cargo builds `[build-dependencies]` only for a package with a build script.

#[cfg(not(target_arch = "wasm32"))]
use proc_macro2 as _;
#[cfg(not(target_arch = "wasm32"))]
use quote as _;
#[cfg(not(target_arch = "wasm32"))]
use syn as _;
#[cfg(not(target_arch = "wasm32"))]
use syn3 as _;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
