#!/usr/bin/env python3
"""Execute the shipped specifications in Tau. Independent oracles check every frame."""

import itertools
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "policies"
GOV = ROOT / "governance/canonical"
TOK = ROOT / "tokenomics/canonical"
TAU = shutil.which(os.environ.get("TAU_BIN", "tau"))
if not TAU:
    raise SystemExit("Set TAU_BIN to the Tau 0.8.6 executable.")
TAU = str(Path(TAU).resolve())
seen = set()


def run(path, rows):
    seen.add(path)
    spec = path.read_text()
    with tempfile.TemporaryDirectory() as work:
        base = Path(work)
        (base / "inputs").mkdir()
        (base / "outputs").mkdir()
        names = re.findall(r'in file\("inputs/(\w+)\.in"\)', spec)
        outputs = set(re.findall(r'out file\("outputs/(\w+)\.out"\)', spec))
        for inp, expected in rows:
            if set(inp) != set(names) or set(expected) != outputs:
                raise ValueError(
                    (path.name, set(inp) ^ set(names), set(expected) ^ outputs)
                )
        for key in names:
            (base / f"inputs/{key}.in").write_text(
                "".join(f"{int(x[key])}\n" for x, _ in rows)
            )
        invoke(path, base)
        for key in sorted(outputs):
            got = (base / f"outputs/{key}.out").read_text().splitlines()
            want = [str(int(y[key])) for _, y in rows]
            if len(got) != len(want):
                raise ValueError((path.name, key, len(got), len(want)))
            for t, (actual, reference) in enumerate(zip(got, want)):
                if actual != reference:
                    raise ValueError((path.name, key, t, actual, reference, rows[t][0]))
    print(f"{path.relative_to(ROOT)}  {len(rows)} frames × {len(outputs)} outputs")


def invoke(path, base, data=""):
    p = subprocess.run(
        [TAU, "-q", "-b", "false", "-S", "error", str(path)],
        cwd=base,
        input=data,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if p.returncode or p.stderr:
        raise RuntimeError((path.name, p.returncode, p.stderr[:800]))
    return p.stdout


def bits(n):
    return itertools.product((0, 1), repeat=n)


def governance():
    rows = []
    for t, s, c, app, safe, link in bits(6):
        inp = {
            "is_policy_tweak": t,
            "is_safety_change": s,
            "is_cap_expand": c,
            "profile_app_ok": app,
            "profile_safety_ok": safe,
            "link_ok": link,
        }
        ok = t + s + c == 1 and link and (app or s) and (safe or t)
        rows.append((inp, {"accept": ok}))
    run(GOV / "mprd_governance_gate.tau", rows)
    console = ROOT / "mprd_governance_gate.tau"
    seen.add(console)
    cases = [(l, a, b, k) for l, a, b in bits(3) for k in (0, 1, 2, 3, 255)]
    data = "".join(f"{v}\n" for case in cases for v in case) + "\n"
    with tempfile.TemporaryDirectory() as base:
        transcript = invoke(console, base, data)
    got = re.findall(r"o_accept\[(\d+)\]\s*:=\s*([01])", transcript)
    want = [
        (str(i), str(int(l and {1: a, 2: b, 3: a and b}.get(k, 0))))
        for i, (l, a, b, k) in enumerate(cases)
    ]
    if got != want:
        raise ValueError(("console", got[:6], transcript[:320]))
    print(f"{console.name}  {len(cases)} console frames")
    quorum, escalation = [], []
    for votes in bits(3):
        n = sum(votes)
        inp = {f"vote_{j}": x for j, x in enumerate(votes)}
        flags = {"at_least_1": n >= 1, "at_least_2": n >= 2}
        quorum.append((inp, dict(**flags, unanimous=n == 3, passed=n >= 2)))
        for tier, lock in itertools.product((0, 1, 2, 3, 4, 255), (0, 1)):
            ok = 1 <= tier <= n and (tier != 3 or lock)
            escalation.append(
                (
                    dict(**inp, tier=tier, timelock_ok=lock),
                    dict(
                        **flags,
                        all_3=n == 3,
                        accepted=ok,
                        is_tier_1=tier == 1,
                        is_tier_2=tier == 2,
                        is_tier_3=tier == 3,
                    ),
                )
            )
    run(GOV / "mprd_committee_quorum.tau", quorum)
    run(GOV / "mprd_escalation.tau", escalation)


def temporal():
    votes, rows = [0, 0, 0], []
    for v, stake in [(1, 1), (1, 1), (1, 0), (1, 1), (0, 1), (1, 1), (1, 1), (1, 1)]:
        prev = {f"voted_{j}_ago": votes[-j] for j in (1, 2, 3)}
        votes.append(v)
        full = all(votes[-3:])
        rows.append(
            (
                {"vote": v, "has_stake": stake},
                dict(
                    **prev,
                    seen_has_stake=stake,
                    partial=all(votes[-2:]),
                    full=full,
                    passed=full and stake,
                ),
            )
        )
    run(GOV / "mprd_conviction.tau", rows)
    rows, start = [], None
    for t, (p, e, sig) in enumerate(
        [
            (1, 1, 1),
            (0, 1, 1),
            (0, 1, 0),
            (0, 1, 1),
            (1, 1, 1),
            (0, 1, 1),
            (1, 1, 1),
            (0, 1, 1),
            (0, 1, 1),
            (0, 1, 1),
            (1, 1, 0),
        ]
    ):
        if p and sig:
            start = t
        age = -1 if start is None else t - start
        executed = age >= 2 and e and sig
        rows.append(
            (
                {"propose": p, "execute": e, "signatures_ok": sig},
                {
                    "seen_propose": p,
                    "seen_execute": e,
                    "seen_signatures_ok": sig,
                    "pending": age >= 0,
                    "waited_1": age >= 1,
                    "waited_2": age >= 2,
                    "ready": age >= 2,
                    "executed": executed,
                },
            )
        )
        if executed:
            start = None
    run(GOV / "mprd_timelock.tau", rows)


def actions():
    groups = [
        "stake_start stake_end auction_reveal",
        "apply_service_tx",
        "accrue_bcr_drip finalize_epoch settle_ops_payroll settle_auction advance_epoch",
        "admit_operator credit_agrs set_opi set_bounds",
    ]
    kinds = {name: i for i, group in enumerate(groups) for name in group.split()}
    rows = []
    for name in ["unknown", *kinds]:
        for auth in (True, False):
            for off in (
                "",
                "link_ok",
                "action_preconds_ok",
                "epoch_phase_ok",
                "action_one_hot_ok",
                "credit_agrs_replay_ok",
            ):
                x = {f"is_{k}": name == k for k in kinds}
                x.update(
                    actor_is_target_ok=auth,
                    service_tx_auth_ok=auth,
                    control_auth_ok=auth,
                    link_ok=True,
                    action_preconds_ok=True,
                    epoch_phase_ok=True,
                    action_one_hot_ok=name in kinds,
                    credit_agrs_replay_ok=True,
                )
                if off:
                    x[off] = False
                a = auth and (name != "credit_agrs" or x["credit_agrs_replay_ok"])
                flags = [a and kinds.get(name) == i for i in range(4)]
                ok = any(flags) and off in ("", "credit_agrs_replay_ok")
                rows.append(
                    (
                        x,
                        {
                            "action_any": name in kinds,
                            "low_impact_ok": flags[0],
                            "service_ok": flags[1],
                            "epoch_transition_ok": flags[2],
                            "admin_ok": flags[3],
                            "allow": ok,
                        },
                    )
                )
    run(
        TOK / "mprd_tokenomics_v6_action_gate.tau",
        [(x, {"allow": y["allow"]}) for x, y in rows],
    )
    run(TOK / "mprd_tokenomics_v6_action_gate_audit.tau", rows)


def pid():
    rows = []
    for b, a, d in [
        (5000, 5000, 100),
        (5001, 5000, 100),
        (4899, 5000, 100),
        (4900, 5000, 100),
        (5000, 4899, 100),
        (5000, 5000, 201),
        (65535, 1, 100),
        (0, 0, 0),
    ]:
        for off in (
            "",
            "link_ok",
            "control_auth_ok",
            "params_version_ok",
            "update_window_ok",
        ):
            x = {
                k: k != off
                for k in (
                    "link_ok",
                    "control_auth_ok",
                    "params_version_ok",
                    "update_window_ok",
                )
            }
            y = {k: x[k] for k in ("params_version_ok", "update_window_ok")}
            for key, old, new in [
                ("burn", 5000, b),
                ("auction", 5000, a),
                ("drip", 100, d),
            ]:
                name = key + ("_rate" if key == "drip" else "_surplus")
                hi, step = (65535, 65535) if b == 65535 else (10000, 100)
                x.update(
                    {
                        f"new_{name}_bps": new,
                        f"old_{name}_bps": old,
                        f"step_{key}_bps": step,
                        f"min_{key}_bps": 1,
                        f"max_{key}_bps": hi,
                    }
                )
                y[f"{key}_in_range_ok"] = 1 <= new <= hi
                y[f"{key}_step_ok"] = abs(old - new) <= step
            y["split_ok"] = a + b <= 10000
            y["all_checks_ok"] = all(y.values())
            y["accept"] = not off and y["all_checks_ok"]
            rows.append((x, y))
    run(TOK / "mprd_tokenomics_v6_pid_update_gate.tau", rows)


def dispatch():
    rows = []
    for risk, cost, approved in itertools.product(
        [0, 1, 2, 2**63, 2**64 - 1], [0, 1, 2, 2**63, 2**64 - 1], (0, 1)
    ):
        x = {
            "risk": risk,
            "cost": cost,
            "max_risk": 1,
            "max_cost": 2**63,
            "approved": approved,
        }
        rows.append((x, {"allow": approved and risk <= 1 and cost <= 2**63}))
    run(ROOT / "execution/mprd_dispatch.tau", rows)


if __name__ == "__main__":
    for suite in (governance, temporal, actions, pid, dispatch):
        suite()
    if set(ROOT.rglob("*.tau")) != seen:
        raise ValueError("uncovered Tau contract")
