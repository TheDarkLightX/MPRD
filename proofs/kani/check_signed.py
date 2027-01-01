#!/usr/bin/env python3
"""Check the shipped signed-slot and boxed execute_ready bodies with abstract IO."""
from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2] / "crates/mprd-core/src"
ANTI = (ROOT / "anti_replay.rs").read_text()
CORE = (ROOT / "lib.rs").read_text()
COMPONENTS = (ROOT / "components.rs").read_text()


def body(text, start, indent=""):
    if text.count(start) != 1:
        raise ValueError(f"ambiguous Rust block: {start}")
    i = text.index(start)
    j = text.index("\n" + indent + "}", i)
    return text[i : j + len(indent) + 2]


def generate():
    source = Path(__file__).with_name("signed_model.rs.in").read_text()
    methods = {
        "CLAIM": body(ANTI, "impl NonceValidator for SignedSlotTracker {").replace(
            "for SignedSlotTracker {", "for SignedSlotTracker<'_> {"),
        "REPLAY": ANTI[ANTI.index("pub enum NonceClaim {"):
                       ANTI.index("// ===", ANTI.index("pub fn finalize_replay_clearance_v1"))],
        "ENRICH": body(CORE, "fn with_replay_clearance(", "    "),
        "PREPARE": body(CORE, "pub fn prepare_execution_ready_with_replay_clearance"),
        "READY": body(body(COMPONENTS, "impl ExecutorAdapter for AntiReplayBoxedExecutor {"),
                      "fn execute_ready(", "    "),
    }
    for name, rust in methods.items():
        marker = f"// {name}_BODY"
        if source.count(marker) != 1:
            raise ValueError(marker)
        source = source.replace(marker, rust)
    return source


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "signed.rs"
        path.write_text(generate())
        subprocess.run([os.environ.get("KANI", "kani"), "--output-format", "terse",
                        "--jobs", "1", str(path)], check=True,
                       env={**os.environ, "RUSTFLAGS": "--edition=2021"})
