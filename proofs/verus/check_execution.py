#!/usr/bin/env python3
"""Verify the runtime source, then require false contracts to be rejected."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FILES = ["crates/mprd-core/src/execution_laws.rs", "crates/mprd-mpb/src/decision.rs"]
# The slice decoder is covered separately by the Kani interpreter equivalence proof.
CODE = "\n".join((ROOT / p).read_text().split("/// None leaves all other programs")[0] for p in FILES)
CONTRACTS = {
    "freshness": """
        (r == Freshness::Current) == (age > 0 && skew >= 0 &&
            (issued as int) - skew <= now && now <= issued + (age as int)),
        (r == Freshness::Invalid) == (age <= 0 || skew < 0),
        (r == Freshness::Expired) == (age > 0 && skew >= 0 && now > issued + (age as int)),
        (r == Freshness::Future) == (age > 0 && skew >= 0 && now < (issued as int) - skew),
    """,
    "covers_window": """
        r == (age > 0 && skew >= 0 && ttl >= age + (skew as int) + 1),
        r ==> forall|issued: int, claimed: int, accepted: int|
            #[trigger] valid_pair(issued, claimed, accepted, age as int, skew as int) ==>
                accepted < claimed + ttl,
    """,
    "follows": """
        r == (same_flow && prior + 1 == step && 0 < old_epoch &&
              old_epoch <= epoch && (old_epoch == epoch ==> same_policy && same_rules)),
    """,
    "may_publish": """
        r == (!( !a.authorized || !a.signed || !a.enqueue || !a.same_score ||
            !a.same_label || !a.same_payload || !a.same_state ||
            !a.same_policy || !a.same_action || !a.same_set )),
    """,
    "improves": """
        (!r) == (found && score <= best),
        forall|permit: bool| #[trigger] pick(r, permit) == (permit && (!found || best < score)),
    """,
    "compare": """
        r == ((op == 48 && !(a < b || a > b)) ||
              (op == 49 && (a < b || a > b)) ||
              (op == 50 && b > a) || (op == 51 && !(b < a)) ||
              (op == 52 && b < a) || (op == 53 && !(b > a))),
    """,
}

def annotated(text):
    if set(re.findall(r'pub fn (\w+)\(', text)) != set(CONTRACTS):
        raise RuntimeError("update the source contracts")
    for name, contract in CONTRACTS.items():
        pattern = rf'(pub fn {name}\([^)]*\) -> )(\w+) \{{'
        text, count = re.subn(pattern, lambda m: f"{m[1]}(r: {m[2]})\n    ensures {contract}\n{{", text)
        assert count == 1, name
    return "use vstd::prelude::*;\nverus! {\n" + """
pub open spec fn valid_pair(issued:int, claimed:int, accepted:int, age:int, skew:int) -> bool {
    issued - skew <= claimed && accepted <= issued + age
}
pub open spec fn pick(better:bool, permit:bool) -> bool { better && permit }
""" + text.replace("//!", "//") + "\n}\n"

def check(text, path):
    path.write_text(annotated(text))
    return subprocess.run([os.environ.get("VERUS","verus"),"--crate-type=lib",str(path)],
                          capture_output=True,text=True,check=False)

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "execution.rs"
        ok = check(CODE, path)
        print(ok.stdout,ok.stderr)
        ok.check_returncode()
        for before, after in [
            ("delta > age", "delta >= age"),
            ("ttl as i128 >", "ttl as i128 >="),
            ("prior == step - 1", "prior == step"),
            ("&& a.signed", "|| a.signed"),
            ("score > best", "score >= best"),
            ("0x32 => a < b", "0x32 => a <= b"),
        ]:
            assert CODE.count(before)==1
            bad=check(CODE.replace(before,after),path)
            if not bad.returncode or "postcondition" not in bad.stderr:
                raise RuntimeError(f"invalid negative control {before}: {bad.stderr}")
            print("Rejected:", after)
