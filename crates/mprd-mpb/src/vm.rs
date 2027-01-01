/// MPB Opcode definitions.
///
/// Design principles:
/// - Single-byte opcodes (cache friendly)
/// - No backward jumps (bounded execution by construction)
/// - Add, subtract, multiply, negate and absolute value saturate. Invalid divisors fail closed.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpCode {
    // Stack manipulation
    Push = 0x01, // Push immediate i64 (followed by 8 bytes LE)
    Pop = 0x02,  // Pop and discard top
    Dup = 0x03,  // Duplicate top of stack
    Swap = 0x04, // Swap top two elements

    // Load from registers (inputs)
    LoadReg = 0x10, // Push register[arg] onto stack

    // Arithmetic
    Add = 0x20,
    Sub = 0x21,
    Mul = 0x22,
    Div = 0x23, // Division by zero → error (fail-closed)
    Mod = 0x24, // Modulo by zero → error
    Neg = 0x25, // Negate (saturating)
    Abs = 0x26, // Absolute value

    // Comparison (push 1 for true, 0 for false)
    Eq = 0x30,
    Ne = 0x31,
    Lt = 0x32,
    Le = 0x33,
    Gt = 0x34,
    Ge = 0x35,

    // Logic (0 = false, nonzero = true)
    And = 0x40,
    Or = 0x41,
    Not = 0x42,

    // Bitvector operations
    BitAnd = 0x50,
    BitOr = 0x51,
    BitXor = 0x52,
    BitNot = 0x53,
    Shl = 0x54, // Shift left (capped at 63)
    Shr = 0x55, // Shift right (capped at 63)

    // Termination
    Halt = 0xFF, // Stop execution, return top of stack
}

/// Execution status of the VM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmStatus {
    Running,
    Halted { result: i64 },
    OutOfFuel,
    StackOverflow,
    StackUnderflow,
    DivisionByZero,
    ArithmeticOverflow,
    InvalidOpcode { opcode: u8 },
    UnexpectedEnd,
}

/// MPB Virtual Machine.
///
/// Invariants:
/// - `stack_ptr <= MAX_STACK`
/// - `fuel` decrements monotonically
#[derive(Clone, Debug)]
pub struct MpbVm {
    stack: [i64; Self::MAX_STACK],
    stack_ptr: usize,
    registers: [i64; Self::MAX_REGISTERS],
    fuel: u32,
    status: VmStatus,
}

enum Progress {
    Continue(usize),
    Halt(i64),
}

impl MpbVm {
    pub const MAX_STACK: usize = 64;
    pub const MAX_REGISTERS: usize = 32;
    pub const DEFAULT_FUEL: u32 = 10_000;

    pub fn new(registers: &[i64]) -> Self {
        let mut vm = Self {
            stack: [0; Self::MAX_STACK],
            stack_ptr: 0,
            registers: [0; Self::MAX_REGISTERS],
            fuel: Self::DEFAULT_FUEL,
            status: VmStatus::Running,
        };

        let n = registers.len().min(Self::MAX_REGISTERS);
        vm.registers[..n].copy_from_slice(&registers[..n]);
        vm
    }

    pub fn with_fuel(registers: &[i64], fuel: u32) -> Self {
        let mut vm = Self::new(registers);
        vm.fuel = fuel;
        vm
    }

    pub fn execute(&mut self, mut bytecode: &[u8]) -> core::result::Result<i64, VmStatus> {
        loop {
            match self.instruction(bytecode)? {
                Progress::Continue(n) => bytecode = &bytecode[n..],
                Progress::Halt(value) => return Ok(value),
            }
        }
    }

    /// Read only the current instruction. Every continuation consumes
    /// 1, 2 or 9 bytes of the given slice and exactly one unit of fuel.
    fn instruction(&mut self, bytecode: &[u8]) -> core::result::Result<Progress, VmStatus> {
        let Some(&opcode) = bytecode.first() else {
            self.status = VmStatus::UnexpectedEnd;
            return Err(self.status);
        };
        if self.fuel == 0 {
            self.status = VmStatus::OutOfFuel;
            return Err(self.status);
        }
        self.fuel -= 1;
        let mut ip = 1usize;
        match opcode {
            // Push
            0x01 => {
                if ip + 8 > bytecode.len() {
                    self.status = VmStatus::UnexpectedEnd;
                    return Err(self.status);
                }
                let bytes: [u8; 8] = match bytecode[ip..ip + 8].try_into() {
                    Ok(b) => b,
                    Err(_) => {
                        self.status = VmStatus::UnexpectedEnd;
                        return Err(self.status);
                    }
                };
                let value = i64::from_le_bytes(bytes);
                ip += 8;
                self.push(value)?;
            }
            // Pop
            0x02 => {
                self.pop()?;
            }
            // Dup
            0x03 => {
                let v = self.peek()?;
                self.push(v)?;
            }
            // Swap
            0x04 => {
                let a = self.pop()?;
                let b = self.pop()?;
                self.push(a)?;
                self.push(b)?;
            }
            // LoadReg
            0x10 => {
                if ip >= bytecode.len() {
                    self.status = VmStatus::UnexpectedEnd;
                    return Err(self.status);
                }
                let reg = bytecode[ip] as usize;
                ip += 1;
                let value = self.registers.get(reg).copied().unwrap_or(0);
                self.push(value)?;
            }

            // Arithmetic
            0x20 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push(a.saturating_add(b))?;
            }
            0x21 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push(a.saturating_sub(b))?;
            }
            0x22 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push(a.saturating_mul(b))?;
            }
            0x23 | 0x24 => {
                let b = self.pop()?;
                if b == 0 {
                    self.status = VmStatus::DivisionByZero;
                    return Err(self.status);
                }
                let a = self.pop()?;
                let Some(value) = (if opcode == 0x23 {
                    a.checked_div(b)
                } else {
                    a.checked_rem(b)
                }) else {
                    self.status = VmStatus::ArithmeticOverflow;
                    return Err(self.status);
                };
                self.push(value)?;
            }
            0x25 => {
                let a = self.pop()?;
                self.push(a.saturating_neg())?;
            }
            0x26 => {
                let a = self.pop()?;
                self.push(a.saturating_abs())?;
            }

            // Comparison
            0x30 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push((a == b) as i64)?;
            }
            0x31 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push((a != b) as i64)?;
            }
            0x32 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push((a < b) as i64)?;
            }
            0x33 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push((a <= b) as i64)?;
            }
            0x34 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push((a > b) as i64)?;
            }
            0x35 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push((a >= b) as i64)?;
            }

            // Logic
            0x40 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push(((a != 0) && (b != 0)) as i64)?;
            }
            0x41 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push(((a != 0) || (b != 0)) as i64)?;
            }
            0x42 => {
                let a = self.pop()?;
                self.push((a == 0) as i64)?;
            }

            // Bitwise
            0x50 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push(a & b)?;
            }
            0x51 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push(a | b)?;
            }
            0x52 => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push(a ^ b)?;
            }
            0x53 => {
                let a = self.pop()?;
                self.push(!a)?;
            }
            0x54 => {
                let shift = self.pop()?.clamp(0, 63) as u32;
                let a = self.pop()?;
                self.push(a << shift)?;
            }
            0x55 => {
                let shift = self.pop()?.clamp(0, 63) as u32;
                let a = self.pop()?;
                self.push(a >> shift)?;
            }

            // Halt
            0xFF => {
                let result = self.peek().unwrap_or(0);
                self.status = VmStatus::Halted { result };
                return Ok(Progress::Halt(result));
            }

            _ => {
                self.status = VmStatus::InvalidOpcode { opcode };
                return Err(self.status);
            }
        }

        Ok(Progress::Continue(ip))
    }

    fn push(&mut self, value: i64) -> core::result::Result<(), VmStatus> {
        if self.stack_ptr >= Self::MAX_STACK {
            self.status = VmStatus::StackOverflow;
            return Err(self.status);
        }
        self.stack[self.stack_ptr] = value;
        self.stack_ptr += 1;
        Ok(())
    }

    fn pop(&mut self) -> core::result::Result<i64, VmStatus> {
        if self.stack_ptr == 0 {
            self.status = VmStatus::StackUnderflow;
            return Err(self.status);
        }
        self.stack_ptr -= 1;
        Ok(self.stack[self.stack_ptr])
    }

    fn peek(&mut self) -> core::result::Result<i64, VmStatus> {
        if self.stack_ptr == 0 {
            self.status = VmStatus::StackUnderflow;
            return Err(self.status);
        }
        Ok(self.stack[self.stack_ptr - 1])
    }
}
