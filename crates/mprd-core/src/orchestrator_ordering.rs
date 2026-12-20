//! Ordering checks for observed call logs and projected model traces.
//!
//! These predicates check relative order. They do not establish that a log
//! is complete or that the caller is authorized to perform an action.

use crate::ltlf;

mod summary;
pub use summary::{PipelineIndex, PipelineSummary};

/// Both the verification call and its outcome require earlier attestation.
/// The outcome can occur without a separate call event in projected logs.
/// Optional audit and recording steps remain ordered if present.
pub fn pipeline_spec() -> ltlf::Formula {
    ltlf::Formula::and(vec![
        ltlf::Formula::precedence("token", "attest"),
        ltlf::Formula::precedence("attest", "verify"),
        // The bounded model emits the outcome in place of the call.
        ltlf::Formula::precedence("attest", "verify_ok"),
        ltlf::Formula::precedence("attest", "verify_fail"),
        ltlf::Formula::precedence("verify_ok", "execute"),
        ltlf::Formula::optional_precedence("record", "execute"),
        ltlf::Formula::precedence("verify_ok", "audit"),
        ltlf::Formula::optional_precedence("audit", "record"),
        ltlf::Formula::optional_precedence("audit", "execute"),
        ltlf::Formula::precedence("verify_ok", "record"),
        // Following a failure, no execution or recording is permitted.
        ltlf::Formula::always(ltlf::Formula::or(vec![
            ltlf::Formula::not_atom("verify_fail"),
            ltlf::Formula::always(ltlf::Formula::not_atom("execute")),
        ])),
        ltlf::Formula::always(ltlf::Formula::or(vec![
            ltlf::Formula::not_atom("verify_fail"),
            ltlf::Formula::always(ltlf::Formula::not_atom("record")),
        ])),
    ])
}

/// Check one name per log entry against the reference formula.
/// For incremental consumption use [`PipelineSummary`].
pub fn trace_respects_pipeline_spec(calls: &[&str]) -> bool {
    let trace: Vec<_> = calls
        .iter()
        .map(|name| ltlf::Valuation::from([(*name).to_owned()]))
        .collect();
    ltlf::eval_trace(pipeline_spec(), &trace)
}
