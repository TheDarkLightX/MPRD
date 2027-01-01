#!/usr/bin/env python3
"""Exercise the real CLI in independent processes with one private temporary outbox."""

import argparse
import json
import os
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples/dispatch"


def run(binary, tmp):
    checks = 0
    outbox = tmp / "queue"
    command = [str(binary), "run", "--format", "json", "--outbox", str(outbox)]

    def call(
        state="state",
        proposals="proposals",
        *,
        execute=True,
        error=None,
        extra=(),
        tau=None,
    ):
        def resolve(name):
            return name if isinstance(name, Path) else EXAMPLES / (name + ".json")

        args = command + [
            "--state",
            str(resolve(state)),
            "--candidates",
            str(resolve(proposals)),
        ]
        if execute:
            args.append("--execute")
        env = os.environ.copy()
        env.pop("MPRD_CONFIG", None)
        if tau:
            env["TAU_BIN"] = str(tau)
        p = subprocess.run(
            [*args, *extra],
            cwd=tmp,
            text=True,
            capture_output=True,
            check=False,
            env=env,
            timeout=20,
        )
        if error is not None:
            if p.returncode == 0 or error not in p.stderr or p.stdout:
                raise RuntimeError((error, p.returncode, p.stdout, p.stderr))
            return None
        if p.returncode:
            raise RuntimeError(p.stderr)
        return json.loads(p.stdout)

    def require(condition, name):
        nonlocal checks
        if not condition:
            raise RuntimeError(name)
        checks += 1
        print("PASS", name)

    def data(obj):
        path = tmp / "input.json"
        path.write_text(json.dumps(obj))
        return path

    a = call(execute=False)
    require(
        a["status"] == "preview"
        and a["item"]["chosen_index"] == 1
        and a["item"]["label"] == "review",
        "highest denied, eligible tie resolved in input order",
    )
    call(proposals="denied", error="no allowed candidates")
    call(
        proposals=data([{"label": "review", "score": 1, "approved": True}]),
        error="unknown field",
    )
    call(
        proposals=data([{"label": "unknown", "score": 1}]),
        error="absent from operator catalog",
    )
    call(proposals=data([{"label": "review", "score": 1}] * 65), error="1 to 64")
    call(extra=["--insecure-demo"], error="cannot execute")
    call(extra=["--policy", "ff" * 32], error="Unknown local policy")
    call(tau=tmp / "missing-tau", error="Tau dispatch:")
    if os.name == "posix":
        fake = tmp / "bad-tau"
        fake.write_text("#!/bin/sh\nprintf '1\\n1\\n' >outputs/allow.out\n")
        fake.chmod(0o700)
        call(tau=fake, error="integer cross-check")
        fake.write_text("#!/bin/sh\nprintf '1\\n' >outputs/allow.out\n")
        call(tau=fake, error="unexpected output size")
    require(
        not outbox.exists(), "preview, refusal and interpreter failures leave no queue"
    )
    release = tmp / "delivered"
    deliver = ("--materialize", str(release))
    call(extra=deliver, error="immutable record")
    require(not release.exists(), "a preview cannot authorize a delivery")
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: call(), range(4)))
    require(
        sorted(x["status"] for x in results)
        == ["published", "replayed", "replayed", "replayed"],
        "four simultaneous publishers, one commit",
    )
    path = outbox / "release/0.json"
    original = path.read_bytes()
    require(
        json.loads(original) == a["item"]
        and all(x["item_hash"] == a["item_hash"] for x in results),
        "commit matches preview and all retries",
    )
    require(
        call()["status"] == "replayed" and path.read_bytes() == original,
        "process restart",
    )
    call(
        proposals=data([{"label": "preview", "score": 7}]),
        error="workflow step already occupied",
    )
    require(path.read_bytes() == original, "conflicting choice cannot replace a commit")
    after = json.loads((EXAMPLES / "after-review.json").read_text())
    call(data(dict(after, previous="00" * 32)), error="predecessor hash mismatch")
    call(data(dict(after, epoch=1)), error="rule epoch mismatch")
    require(
        not (outbox / "release/1.json").exists(),
        "stale predecessor and changed rules at same epoch refused",
    )
    nxt = call("after-review")
    require(
        nxt["status"] == "published"
        and nxt["item"]["label"] == "publish"
        and nxt["item"]["previous"] == a["item_hash"],
        "updated rules linked to the prior step",
    )
    call(
        data(dict(after, epoch=1, step=2, previous=nxt["item_hash"])),
        error="rule epoch mismatch",
    )
    target = release / "release/1.txt"
    commit = outbox / "release/1.json"
    record = commit.read_bytes()
    commit.write_bytes(record.replace(b"Release notes", b"Altered notes"))
    call("after-review", extra=deliver, error="queued item differs from replay")
    require(not release.exists(), "a changed queue item cannot supply delivery text")
    commit.write_bytes(record)
    with ThreadPoolExecutor(max_workers=4) as pool:
        deliveries = list(
            pool.map(lambda _: call("after-review", extra=deliver), range(4))
        )
    require(
        sorted(x["status"] for x in deliveries)
        == ["already_materialized"] * 3 + ["materialized"]
        and target.read_bytes() == after["actions"][0]["payload"].encode(),
        "concurrent deliveries publish the exact reviewed bytes just once",
    )
    before = target.stat()
    call("after-review", extra=deliver)
    require(
        before.st_ino == target.stat().st_ino
        and before.st_mtime_ns == target.stat().st_mtime_ns,
        "a retry leaves the destination untouched",
    )
    target.write_text("keep this")
    call(
        "after-review",
        extra=deliver,
        error="destination already contains different text",
    )
    require(
        target.read_text() == "keep this", "an existing unrelated file is preserved"
    )
    path.write_bytes(b"{")
    call(error="workflow step already occupied")
    call("after-review", error="predecessor hash mismatch")
    require(
        path.read_bytes() == b"{",
        "truncated file fails closed and stays available for reconciliation",
    )
    state = json.loads((EXAMPLES / "state.json").read_text())
    state["workflow"] = "independent"
    state["actions"][0]["approved"] = True
    state["actions"][0]["risk"] = 0
    state["actions"][0]["cost"] = 6
    got = call(data(state))
    require(
        got["item"]["label"] == "review",
        "cost above cap is denied without losing exact-boundary offer",
    )
    many = [{"label": "review", "score": -(2**63)} for _ in range(64)]
    many[-1] = {"label": "preview", "score": 2**63 - 1}
    got = call(proposals=data(many), execute=False)
    require(
        got["item"]["chosen_index"] == 63,
        "64 proposals, repeated facts and both score extremes",
    )
    state["workflow"] = "../elsewhere"
    call(data(state), error="ASCII workflow")
    require(not (tmp / "elsewhere").exists(), "a workflow name cannot escape its root")
    print(f"{checks} groups passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "binary", type=Path, nargs="?", default=ROOT / "target/debug/mprd"
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        run(args.binary.resolve(), Path(work))
