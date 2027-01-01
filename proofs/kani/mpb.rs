//! Compile the exact runtime instruction bodies in a dependency-free harness.
#![allow(dead_code)]
#[path = "../../crates/mprd-mpb/src/decision.rs"]
mod decision;
include!("../../crates/mprd-mpb/src/vm.rs");

// Only PUSH and LOAD read past byte zero, by eight bytes and one byte
// respectively. Ten bytes also includes a suffix after a maximal instruction.
#[kani::proof]
fn instruction_safety() {
    let data: [u8; 10] = kani::any();
    let n: usize = kani::any();
    let depth: usize = kani::any();
    let fuel: u32 = kani::any();
    kani::assume(n <= data.len() && depth <= MpbVm::MAX_STACK);
    let mut vm = MpbVm {
        stack: kani::any(),
        stack_ptr: depth,
        registers: kani::any(),
        fuel,
        status: VmStatus::Running,
    };
    let result = vm.instruction(&data[..n]);
    assert!(vm.stack_ptr <= MpbVm::MAX_STACK);
    assert!(vm.fuel == if n == 0 || fuel == 0 { fuel } else { fuel - 1 });
    match result {
        Ok(Progress::Continue(k)) => {
            assert!(k > 0 && k <= n && vm.fuel < fuel);
            assert!(
                k == match data[0] {
                    1 => 9,
                    16 => 2,
                    _ => 1,
                }
            );
        }
        Ok(Progress::Halt(value)) => {
            assert!(data[0] == 255 && fuel > 0 && n > 0);
            assert!(value == if depth == 0 { 0 } else { vm.stack[depth - 1] });
        }
        Err(_) => assert!(n == 0 || fuel == 0 || data[0] != 255),
    }
}

fn compare_case(op: u8) {
    let regs: [i64; 32] = kani::any();
    let fuel: u32 = kani::any();
    let code = [0x10, kani::any(), 0x10, kani::any(), op, 0xff];
    let mut vm = MpbVm::with_fuel(&regs, fuel);
    let mut run = || -> Result<bool, VmStatus> {
        assert!(matches!(vm.instruction(&code)?, Progress::Continue(2)));
        assert!(matches!(vm.instruction(&code[2..])?, Progress::Continue(2)));
        assert!(matches!(vm.instruction(&code[4..])?, Progress::Continue(1)));
        match vm.instruction(&code[5..])? {
            Progress::Halt(x) => Ok(x != 0),
            _ => unreachable!(),
        }
    };
    let reference = run();
    assert!(reference.is_ok() == (fuel >= 4));
    assert!(decision::specialized(&code, &regs, fuel) == Some(reference.unwrap_or(false)));
}

#[kani::proof]
fn eq() {
    compare_case(48)
}
#[kani::proof]
fn ne() {
    compare_case(49)
}
#[kani::proof]
fn lt() {
    compare_case(50)
}
#[kani::proof]
fn le() {
    compare_case(51)
}
#[kani::proof]
fn gt() {
    compare_case(52)
}
#[kani::proof]
fn ge() {
    compare_case(53)
}

#[kani::proof]
fn exact_recognizer() {
    let code: [u8; 6] = kani::any();
    let fast = decision::specialized(&code, &[0; 32], 4);
    assert!(
        fast.is_some()
            == (code[0] == 16 && code[2] == 16 && code[4] >= 48 && code[4] <= 53 && code[5] == 255)
    );
}
