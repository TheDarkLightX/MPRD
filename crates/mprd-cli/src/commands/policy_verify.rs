//! `mprd policy verify` command implementation

use anyhow::{Context, Result};
use mprd_krr::composition::{validate_wff, CompositionVerifier};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

use super::load_config;

pub fn run(
    policy_path: PathBuf,
    cases_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
) -> Result<()> {
    let config = load_config(config_path)?;
    let tau_binary = config
        .tau_binary
        .or_else(|| std::env::var("TAU_BIN").ok())
        .unwrap_or_else(|| "tau".into());

    let policy_raw = fs::read_to_string(&policy_path)
        .with_context(|| format!("Failed to read policy file: {}", policy_path.display()))?;
    let policy_wff = TauWff::parse(&policy_raw)
        .with_context(|| format!("Invalid Tau WFF in policy file: {}", policy_path.display()))?;

    let solver = CompositionVerifier::new(tau_binary);
    let policy_sat = solver
        .is_satisfiable(&policy_wff.0)
        .context("Tau could not decide the policy WFF")?;

    println!("Policy verification");
    println!();
    println!("  Policy: {}", policy_path.display());
    println!("  WFF length: {} bytes", policy_wff.len());
    println!(
        "  Satisfiability: {}",
        if policy_sat { "SAT" } else { "UNSAT" }
    );
    println!();

    let Some(cases_path) = cases_path else {
        println!("No test cases provided.");
        return Ok(());
    };

    let cases = load_test_cases(&cases_path)?;
    if cases.is_empty() {
        println!("No test cases found in {}", cases_path.display());
        return Ok(());
    }

    println!("Test cases: {}", cases.len());

    let mut failures = Vec::new();
    for (idx, case) in cases.into_iter().enumerate() {
        let label = case.name.unwrap_or_else(|| format!("case_{}", idx + 1));
        let combined = TauWff::conjoin(&policy_wff, &case.wff)
            .with_context(|| format!("Failed to combine WFF for {}", label))?;

        match solver.is_satisfiable(&combined.0) {
            Ok(actual) => {
                if actual == case.expect_sat {
                    println!("  [OK] {}", label);
                } else {
                    let expected_str = if case.expect_sat { "SAT" } else { "UNSAT" };
                    let actual_str = if actual { "SAT" } else { "UNSAT" };
                    println!(
                        "  [FAIL] {}: expected {}, got {}",
                        label, expected_str, actual_str
                    );
                    failures.push(label);
                }
            }
            Err(err) => {
                println!("  [FAIL] {}: tau error: {}", label, err);
                failures.push(label);
            }
        }
    }

    if failures.is_empty() {
        println!();
        println!("All test cases passed.");
        return Ok(());
    }

    println!();
    println!("{} test case(s) failed.", failures.len());
    std::process::exit(1);
}

#[derive(Clone, Debug)]
struct TauWff(String);

impl TauWff {
    fn parse(raw: &str) -> Result<Self> {
        let normalized: String = raw
            .chars()
            .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
            .collect();
        let trimmed = normalized.trim();

        validate_wff(trimmed)?;
        Ok(Self(trimmed.to_string()))
    }

    fn conjoin(left: &TauWff, right: &TauWff) -> Result<Self> {
        TauWff::parse(&format!("({}) && ({})", left.0, right.0))
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

#[derive(Debug)]
struct PolicyTestCase {
    name: Option<String>,
    wff: TauWff,
    expect_sat: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyTestCaseInput {
    #[serde(default)]
    name: Option<String>,
    wff: String,
    #[serde(alias = "expected", alias = "expect")]
    expect_sat: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyTestCases {
    cases: Vec<PolicyTestCaseInput>,
}

fn load_test_cases(path: &Path) -> Result<Vec<PolicyTestCase>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read test cases file: {}", path.display()))?;
    let cases = parse_test_cases(&raw)
        .with_context(|| format!("Failed to parse test cases file: {}", path.display()))?;

    cases
        .into_iter()
        .enumerate()
        .map(|(idx, input)| {
            let wff = TauWff::parse(&input.wff).with_context(|| {
                let label = input.name.as_deref().unwrap_or("unnamed");
                format!("Invalid WFF in test case {} ({})", idx + 1, label)
            })?;

            Ok(PolicyTestCase {
                name: input.name,
                wff,
                expect_sat: input.expect_sat,
            })
        })
        .collect()
}

fn parse_test_cases(raw: &str) -> Result<Vec<PolicyTestCaseInput>> {
    if let Ok(wrapper) = serde_json::from_str::<PolicyTestCases>(raw) {
        return Ok(wrapper.cases);
    }

    if let Ok(cases) = serde_json::from_str::<Vec<PolicyTestCaseInput>>(raw) {
        return Ok(cases);
    }

    let wrapped_err = serde_json::from_str::<PolicyTestCases>(raw)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    let list_err = serde_json::from_str::<Vec<PolicyTestCaseInput>>(raw)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    anyhow::bail!(
        "Test cases must be a JSON array or object with 'cases'. Errors: {} | {}",
        wrapped_err,
        list_err
    );
}

#[cfg(test)]
mod tests {
    use super::TauWff;

    #[test]
    fn wff_parse_accepts_basic_formula() {
        let wff = TauWff::parse("1 = 1").expect("valid wff");
        assert_eq!(wff.len(), "1 = 1".len());
    }

    #[test]
    fn wff_parse_rejects_empty() {
        let err = TauWff::parse("").unwrap_err();
        assert!(err.to_string().contains("empty"));
    }

    #[test]
    fn wff_parse_rejects_dangerous_tokens() {
        let err = TauWff::parse("1 = 1; quit").unwrap_err();
        assert!(err.to_string().contains("disallowed"));
    }

    #[test]
    fn wff_parse_normalizes_newlines() {
        let wff = TauWff::parse("1 = 1\n&& 1 = 1").expect("valid wff");
        assert!(wff.len() > 0);
    }
}
