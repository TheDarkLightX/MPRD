#!/usr/bin/env python3
"""Check the compiled crate's Rust source with Verus. Only add specifications."""

import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "crates/mprd-core/src/dispatch_kernel.rs"
RUST = SRC.read_text()
SPEC = """
pub open spec fn ok(o: Offer, r: u64, c: u64) -> bool {
    o.approved && o.risk <= r && o.cost <= c
}

pub open spec fn optimal(rows: Seq<Offer>, n: int, r: u64, c: u64, best: Option<usize>) -> bool {
    match best {
        None => forall|j: int| 0 <= j < n ==> !ok(#[trigger] rows[j], r, c),
        Some(k) => {
            &&& 0 <= k < n
            &&& ok(rows[k as int], r, c)
            &&& forall|j: int| 0 <= j < n && ok(#[trigger] rows[j], r, c) ==>
                (rows[j].score < rows[k as int].score ||
                 (rows[j].score == rows[k as int].score && k <= j))
        },
    }
}
"""
ANNOTATIONS = [
    ("-> bool {", "-> (ans: bool)\n    ensures ans == ok(*row, risk, cost)\n{"),
    (
        "-> Option<usize> {",
        "-> (ans: Option<usize>)\n    ensures optimal(rows@, rows@.len() as int, risk, cost, ans)\n{",
    ),
    (
        "while i < rows.len() {",
        """while i < rows.len()
        invariant
            i <= rows.len(),
            optimal(rows@, i as int, risk, cost, best),
        decreases rows.len() - i,
    {""",
    ),
]


def annotated(source):
    for before, after in ANNOTATIONS:
        if source.count(before) != 1:
            raise ValueError(f"unexpected Rust signature or loop: {before}")
        source = source.replace(before, after)
    return (
        "use vstd::prelude::*;\nverus! {\n" + source.replace("//!", "//") + SPEC + "}\n"
    )


def check(src, path):
    path.write_text(annotated(src))
    return subprocess.run(
        [os.environ.get("VERUS", "verus"), "--crate-type=lib", str(path)],
        text=True,
        capture_output=True,
        check=False,
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "dispatch.rs"
        checked = check(RUST, path)
        print(checked.stdout, checked.stderr)
        checked.check_returncode()
        # A tie-breaking change must fail on the postcondition or invariant.
        bad = check(RUST.replace(".score > rows[j]", ".score >= rows[j]"), path)
        if not bad.returncode or "invariant" not in bad.stderr:
            raise RuntimeError(
                f"expected a rejected tie mutation: {bad.stdout} {bad.stderr}"
            )
        print("Rejected >= mutation")
