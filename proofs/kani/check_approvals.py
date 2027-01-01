#!/usr/bin/env python3
"""Check the live admission, reconciliation and selected-token predicates."""
import os
from pathlib import Path
import subprocess
import tempfile

from check_signed import body, CORE, ROOT

BRIDGE = (ROOT.parents[1] / "mprd-cli/src/commands/serve/governance.rs").read_text()


def generate():
    declarations = []
    for name in [
        "pub enum GovernanceUpdateKindV1 {",
        "pub struct GovernanceAdmissionWitnessV1 {",
        "pub struct PolicyRef {",
        "pub struct StateRef {",
    ]:
        declarations.append("#[derive(Debug, Clone, Copy, PartialEq, Eq, kani::Arbitrary)]")
        declarations.append(body(CORE, name))
    declarations.extend([
        "#[derive(Debug, Clone, Copy, PartialEq, Eq, kani::Arbitrary)]",
        next(line for line in CORE.splitlines() if line.startswith("pub struct Hash32(")),
        body(CORE, "pub struct DecisionToken {"),
        body(CORE, "pub fn governance_admission_witness_from_fields_v1("),
        body(CORE, "fn reconcile_governance_admission("),
        body(BRIDGE, "pub(super) struct Admission {").replace("pub(super)", "pub"),
        "impl Admission {",
        body(BRIDGE, "fn matches_token(", "    "),
        "}",
    ])
    model = Path(__file__).with_name("approvals.rs.in").read_text()
    return "\n".join(declarations) + "\n" + model


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "approvals.rs"
        path.write_text(generate())
        subprocess.run(
            [os.environ.get("KANI", "kani"), "--output-format", "terse", "--jobs", "1", str(path)],
            check=True,
            env={**os.environ, "RUSTFLAGS": "--edition=2021"},
        )
