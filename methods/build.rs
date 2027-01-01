//! Build script for MPRD Risc0 methods.
//!
//! This compiles the guest program to RISC-V ELF and generates the image ID.

fn main() {
    println!("cargo:rerun-if-env-changed=RISC0_SKIP_BUILD");
    println!("cargo:rerun-if-env-changed=RISC0_FORCE_BUILD");

    let out_dir = std::path::PathBuf::from(
        std::env::var_os("OUT_DIR").expect("OUT_DIR must be set by Cargo"),
    );
    let methods_rs = out_dir.join("methods.rs");

    let write_placeholder = || {
        // Keep this in sync with the constants referenced by downstream crates/tests.
        let stub = r#"// @generated (placeholder)
// Risc0 methods are not embedded in this build.
//
// - Set `RISC0_SKIP_BUILD=0` and ensure the Risc0 toolchain + target are installed to embed real methods.
// - Or set `RISC0_SKIP_BUILD=1` to silence method embedding entirely (IDs remain all-zero).

pub const MPRD_GUEST_ELF: &[u8] = &[];
pub const MPRD_MPB_GUEST_ELF: &[u8] = &[];
pub const MPRD_TAU_COMPILED_GUEST_ELF: &[u8] = &[];

pub const MPRD_GUEST_ID: [u32; 8] = [0; 8];
pub const MPRD_MPB_GUEST_ID: [u32; 8] = [0; 8];
pub const MPRD_TAU_COMPILED_GUEST_ID: [u32; 8] = [0; 8];
"#;
        std::fs::write(&methods_rs, stub).expect("write placeholder methods.rs");
    };

    println!("cargo:rerun-if-env-changed=RISC0_HOME");
    println!("cargo:rerun-if-env-changed=RISC0_BUILD_DEBUG");
    for path in ["guest", "mpb_guest", "tau_compiled_guest"] {
        for file in ["Cargo.toml", "Cargo.lock", "src"] {
            println!("cargo:rerun-if-changed={path}/{file}");
        }
    }
    for path in [
        "mpb_guest/build.rs",
        "../crates/mprd-mpb/src",
        "../crates/mprd-risc0-shared/src",
        "../crates/mprd-mpb/Cargo.toml",
        "../crates/mprd-risc0-shared/Cargo.toml",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    let force = std::env::var("RISC0_FORCE_BUILD").as_deref() == Ok("1");
    // risc0-build treats any nonempty skip value as a request to skip.
    // Normalize our documented "0" and reject conflicting release flags.
    if std::env::var("RISC0_SKIP_BUILD").as_deref() == Ok("0") {
        std::env::remove_var("RISC0_SKIP_BUILD");
    }
    if std::env::var("RISC0_SKIP_BUILD").as_deref() == Ok("1") {
        assert!(!force, "cannot force and skip RISC Zero guest embedding");
        println!(
            "cargo:warning=RISC0_SKIP_BUILD=1: using placeholder methods (ELF empty, IDs all-zero)"
        );
        write_placeholder();
        return;
    }

    assert!(
        std::env::var_os("RISC0_SKIP_BUILD").is_none(),
        "RISC0_SKIP_BUILD must be 0 or 1"
    );

    // If the Risc0 toolchain/target isn't installed, allow non-proof tasks (clippy, docs, etc.)
    // to proceed with placeholders. Production builds should set RISC0_FORCE_BUILD=1.
    let home = std::env::var_os("RISC0_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|p| std::path::PathBuf::from(p).join(".risc0")));
    if !force && !home.is_some_and(|p| p.join("settings.toml").is_file()) {
        println!("cargo:warning=Missing RISC Zero toolchain. Use tools/install-risc0.sh and tools/qualify-risc0.sh for embedded builds.");
        write_placeholder();
        return;
    }
    // Host Clippy cannot drive the guest compiler. Nested Cargo must use
    // the pinned RISC Zero rustc even when the host is linted.
    if std::env::var_os("CLIPPY_ARGS").is_some() {
        std::env::remove_var("RUSTC_WORKSPACE_WRAPPER");
        std::env::remove_var("CLIPPY_ARGS");
    }
    std::env::set_var("RISC0_BUILD_LOCKED", "1");
    // Build the guest program (fail-closed if it errors; placeholder would mask real issues).
    risc0_build::embed_methods();
}
