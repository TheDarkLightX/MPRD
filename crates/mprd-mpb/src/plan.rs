//! Prepare state lookups once per decision, preserving binding order and
//! candidate fallback. Never reuse this plan with another signed snapshot.
use super::*;
enum Source<'a> {
    Score,
    Constant(i64),
    Parameter(&'a [u8]),
}

pub struct Evaluation<'a> {
    code: &'a [u8],
    fields: Vec<(usize, Source<'a>)>,
    fuel: u32,
}

impl<'a> Evaluation<'a> {
    pub fn prepare(
        code: &'a [u8],
        state: &[u8],
        vars: &[(&'a [u8], u8)],
        fuel: u32,
    ) -> Result<Self, RegisterMappingError> {
        let mut fields = Vec::with_capacity(vars.len());
        for &(name, index) in vars {
            if index as usize >= MpbVm::MAX_REGISTERS {
                continue;
            }
            let source = if name == b"score" {
                Source::Score
            } else if let Some(v) = lookup_kv_value_i64_v1(state, name)? {
                Source::Constant(v)
            } else {
                Source::Parameter(name)
            };
            fields.push((index as usize, source));
        }
        Ok(Self { code, fields, fuel })
    }
    pub fn bind(
        &self,
        candidate: &[u8],
    ) -> Result<(i64, [i64; MpbVm::MAX_REGISTERS]), RegisterMappingError> {
        let score = candidate_score_from_preimage_v1(candidate)?;
        let mut regs = [0; MpbVm::MAX_REGISTERS];
        for &(index, ref source) in &self.fields {
            regs[index] = match source {
                Source::Score => score,
                Source::Constant(x) => *x,
                Source::Parameter(name) => {
                    lookup_candidate_param_i64_v1(candidate, name)?.unwrap_or(0)
                }
            };
        }
        Ok((score, regs))
    }
    pub fn allows(&self, regs: &[i64; MpbVm::MAX_REGISTERS]) -> bool {
        if let Some(allowed) = decision::specialized(self.code, regs, self.fuel) {
            return allowed;
        }
        MpbVm::with_fuel(regs, self.fuel)
            .execute(self.code)
            .is_ok_and(|v| v != 0)
    }
}
