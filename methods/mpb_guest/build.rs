//! Precompute only the descriptor hashes fixed by the public protocol.
use mprd_risc0_shared::*;
fn main() {
    let mut output = String::new();
    for (key, value) in [
        ("STATE", state_encoding_id_v1()),
        ("ACTION", action_encoding_id_v1()),
        ("VERSION", policy_exec_version_id_v1()),
        ("KIND", policy_exec_kind_mpb_id_v1()),
        ("LIMITS", limits_hash_mpb_v1()),
    ] {
        output.push_str(&format!("const {key}: [u8;32] = {value:?};\n"));
    }
    std::fs::write(
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("ids.rs"),
        output,
    )
    .unwrap();
}
