//! Only the earliest maximum and the full ordered commitments are public.
//! This predicate is used after parsing and hashing each offer.
#[inline]
pub fn improves(found: bool, best: i64, score: i64) -> bool {
    !found || score > best
}

/// Predecoded two-load comparison. The fallback is the ordinary interpreter.
#[inline]
pub fn compare(op: u8, a: i64, b: i64) -> bool {
    match op {
        0x30 => a == b,
        0x31 => a != b,
        0x32 => a < b,
        0x33 => a <= b,
        0x34 => a > b,
        0x35 => a >= b,
        _ => false,
    }
}

/// None leaves all other programs (including malformed ones) to the VM.
pub fn specialized(code: &[u8], regs: &[i64; 32], fuel: u32) -> Option<bool> {
    if let [0x10, x, 0x10, y, op @ 0x30..=0x35, 0xff] = code {
        let get = |r: &u8| regs.get(*r as usize).copied().unwrap_or(0);
        Some(fuel >= 4 && compare(*op, get(x), get(y)))
    } else {
        None
    }
}
