#!/usr/bin/env python3
"""Generate symbolic inputs from the Rust declarations; import the actual modules.
A command is arbitrary over every variant and every argument. No field bounds
are assumed beyond the Rust types. Reject unhandled declaration syntax.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2] / "crates/mprd-core/src/verified_kernels"

def variants(text,name):
    m = re.search(r'pub enum '+name+r'\s*\{(.*?)\n\}',text,re.S)
    if not m: raise ValueError(name)
    src = m[1].strip()
    out = []
    while src:
        v = re.match(r'(\w+)\s*(?:\{([^{}]*)\})?\s*,',src,re.S)
        if not v: raise ValueError(src)
        out.append(v.groups())
        src = src[v.end():].strip()
    return out

def choose(values):
    if not values or len(values)>256: raise ValueError(values)
    arms=[f"{i} => {expr}" for i,expr in enumerate(values[:-1])]
    return "match kani::any::<u8>() {"+",".join(arms+[f"_ => {values[-1]}"])+"}"

def generate(folder):
    types=(folder/"types.rs").read_text()
    def any_value(ty):
        if ty in {"u64","bool"}: return f"kani::any::<{ty}>()"
        values=variants(types,ty)
        if any(body is not None for _,body in values): raise ValueError(ty)
        return choose([f"{ty}::{v}" for v,_ in values])
    def fields(body):
        expr=[]
        for item in body.split(','):
            if not item.strip(): continue
            name,ty=re.fullmatch(r'(?:pub\s+)?(\w+):\s*(\w+)',item.strip()).groups()
            expr.append(f"{name}: {any_value(ty)}")
        return "{"+", ".join(expr)+"}"
    state=fields(re.search(r'pub struct State\s*\{(.*?)\n\}',(folder/'state.rs').read_text(),re.S)[1])
    cmds=[f"Command::{v}"+('' if args is None else fields(args)) for v,args in variants((folder/'command.rs').read_text(),"Command")]
    name=folder.name
    print(name,len(cmds),"commands",flush=True)
    return f"""
#[path="{folder}/mod.rs"] mod {name};
#[kani::proof]
fn {name}_closure() {{
    use {name}::*;
    assert!(check_invariants(&State::init()).is_ok());
    let s = State {state};
    let c = {choose(cmds)};
    let was_valid = check_invariants(&s).is_ok();
    if let Ok((post, _effects)) = step(&s, c) {{
        assert!(was_valid);
        assert!(check_invariants(&post).is_ok());
    }}
}}
""",len(cmds)

if __name__=='__main__':
    active=set(re.findall(r'^pub mod (\w+);',(ROOT/'mod.rs').read_text(),re.M))-{'kani_harnesses'}
    discovered={d.name for d in ROOT.iterdir() if (d/'step.rs').is_file()}
    if not active or active != discovered: raise ValueError(active ^ discovered)
    with tempfile.TemporaryDirectory() as d:
        generated=[generate(ROOT/name) for name in sorted(active)]
        path=Path(d)/'machines.rs'
        path.write_text('#![allow(unused,unused_comparisons,unexpected_cfgs)]\n'+''.join(src for src,_ in generated))
        print(len(active),"machines",sum(n for _,n in generated),"variants",flush=True)
        cmd=[os.environ.get("KANI","kani"),"--output-format","terse","--jobs",os.environ.get("KANI_JOBS","3"),str(path)]
        run=subprocess.run(cmd,cwd=d,env=dict(os.environ,RUSTFLAGS="--edition=2021"),text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        print(run.stdout)
        run.check_returncode()
        if f"{len(active)} successfully verified harnesses, 0 failures, {len(active)} total" not in run.stdout:
            raise RuntimeError("incomplete proof summary")
