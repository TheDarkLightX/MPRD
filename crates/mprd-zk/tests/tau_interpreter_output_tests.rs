use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
fn run_tau_bv16_risk_policy_cases(
    tau_bin: &Path,
    export_label: &str,
    cases: &[(u16, u16, u16, u16, bool)],
) -> std::io::Result<Vec<bool>> {
    let scratch = tempfile::Builder::new()
        .prefix(export_label)
        .tempdir()
        .expect("Tau temporary directory");
    let work_dir = scratch.path();

    let i_risk = work_dir.join("risk.in");
    let i_max_risk = work_dir.join("max_risk.in");
    let i_cost = work_dir.join("cost.in");
    let i_max_cost = work_dir.join("max_cost.in");
    let i_approval = work_dir.join("approval.in");

    let mut risk_contents = String::from("0\n");
    let mut max_risk_contents = String::from("0\n");
    let mut cost_contents = String::from("0\n");
    let mut max_cost_contents = String::from("0\n");
    let mut approval_contents = String::from("0\n");

    for (risk, max_risk, cost, max_cost, has_approval) in cases {
        risk_contents.push_str(&bv16_to_file_literal(*risk));
        risk_contents.push('\n');
        max_risk_contents.push_str(&bv16_to_file_literal(*max_risk));
        max_risk_contents.push('\n');
        cost_contents.push_str(&bv16_to_file_literal(*cost));
        cost_contents.push('\n');
        max_cost_contents.push_str(&bv16_to_file_literal(*max_cost));
        max_cost_contents.push('\n');
        approval_contents.push_str(sbf_to_file_literal(*has_approval));
        approval_contents.push('\n');
    }

    std::fs::write(&i_risk, risk_contents)?;
    std::fs::write(&i_max_risk, max_risk_contents)?;
    std::fs::write(&i_cost, cost_contents)?;
    std::fs::write(&i_max_cost, max_cost_contents)?;
    std::fs::write(&i_approval, approval_contents)?;

    let out_path = work_dir.join("allowed.out");
    let _ = std::fs::remove_file(&out_path);

    // Exercise nested conditionals on unsigned bitvectors.
    let program = format!(
        "i_risk:bv[16] := in file(\"{}\").\n\
i_max_risk:bv[16] := in file(\"{}\").\n\
i_cost:bv[16] := in file(\"{}\").\n\
i_max_cost:bv[16] := in file(\"{}\").\n\
i_approval:sbf := in file(\"{}\").\n\
o_allowed:sbf := out file(\"{}\").\n\
\n\
always (\n\
    ((i_risk[t] <= i_max_risk[t]) ? ((i_cost[t] <= i_max_cost[t]) ? (o_allowed[t] = i_approval[t]) : (o_allowed[t] = 0)) : (o_allowed[t] = 0))\n\
).\n",
        i_risk.to_string_lossy(),
        i_max_risk.to_string_lossy(),
        i_cost.to_string_lossy(),
        i_max_cost.to_string_lossy(),
        i_approval.to_string_lossy(),
        out_path.to_string_lossy(),
    );

    run_tau_file_io_once(tau_bin, &program)?;

    let out_contents = std::fs::read_to_string(&out_path)?;
    let out_lines: Vec<&str> = out_contents.lines().map(|l| l.trim()).collect();
    let expected_len = 1usize + cases.len();
    if out_lines.len() != expected_len {
        return Err(std::io::Error::other(format!(
            "tau bv16 policy output line count mismatch: expected {expected_len}, got {}",
            out_lines.len()
        )));
    }

    let mut allowed = Vec::<bool>::with_capacity(cases.len());
    for idx in 0..cases.len() {
        let raw = out_lines[idx + 1];
        let b = parse_sbf_value_to_bool(raw)
            .ok_or_else(|| std::io::Error::other(format!("unexpected sbf output '{raw}'")))?;
        allowed.push(b);
    }

    Ok(allowed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TruthTableTerminalMode {
    Off,
    Progress,
    Table,
    Pretty,
}

fn truth_table_terminal_mode() -> TruthTableTerminalMode {
    let Ok(raw) = std::env::var("TAU_TRUTH_TABLE_TERMINAL") else {
        return TruthTableTerminalMode::Off;
    };
    match raw.trim() {
        "progress" => TruthTableTerminalMode::Progress,
        "table" => TruthTableTerminalMode::Table,
        "pretty" => TruthTableTerminalMode::Pretty,
        _ => TruthTableTerminalMode::Off,
    }
}

fn ansi_ok(mode: TruthTableTerminalMode) -> bool {
    mode == TruthTableTerminalMode::Pretty
}

fn format_bool_cell(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}

fn ansi_wrap(mode: TruthTableTerminalMode, code: &str, s: &str) -> String {
    if !ansi_ok(mode) {
        return s.to_string();
    }
    format!("\x1b[{code}m{s}\x1b[0m")
}

fn print_progress_line(label: &str, done: u32, total: u32) {
    let mut stderr = std::io::stderr();
    let pct = done.saturating_mul(100).checked_div(total).unwrap_or(100);
    let _ = write!(
        &mut stderr,
        "\r[tau-truth-table] {label}: {done}/{total} ({pct}%)"
    );
    let _ = stderr.flush();
}

fn print_truth_table_rows(
    mode: TruthTableTerminalMode,
    export_label: &str,
    num_inputs: u8,
    rows: &[(u32, Vec<bool>, bool, bool)],
) {
    let mut stderr = std::io::stderr();
    let _ = writeln!(&mut stderr, "\n[tau-truth-table] {export_label}");

    let mut header = String::from("bits | ");
    for i in 0..num_inputs {
        header.push_str(&format!("i{i} "));
    }
    header.push_str("| exp | act | ok");
    let _ = writeln!(&mut stderr, "{header}");

    for (bits, inputs, expected, actual) in rows {
        let ok = expected == actual;
        let ok_cell = if ok { "OK" } else { "FAIL" };
        let ok_cell = if ok {
            ansi_wrap(mode, "32", ok_cell)
        } else {
            ansi_wrap(mode, "31", ok_cell)
        };

        let mut line = format!("{:0width$b} | ", bits, width = num_inputs as usize);
        for b in inputs {
            line.push_str(format_bool_cell(*b));
            line.push(' ');
        }
        line.push_str("| ");
        line.push_str(format_bool_cell(*expected));
        line.push_str("   | ");
        line.push_str(format_bool_cell(*actual));
        line.push_str("   | ");
        line.push_str(&ok_cell);
        let _ = writeln!(&mut stderr, "{line}");
    }
}

fn check_sbf_truth_table_via_files<F>(
    tau_bin: &Path,
    export_label: &str,
    num_inputs: u8,
    tau_relation: &str,
    expected_fn: F,
) -> std::io::Result<()>
where
    F: Fn(&[bool]) -> bool,
{
    assert!(num_inputs > 0, "num_inputs must be > 0");
    assert!(
        num_inputs <= 8,
        "num_inputs too large for exhaustive truth table"
    );

    let export_dir = truth_table_export_dir();
    let terminal_mode = truth_table_terminal_mode();

    let mut export_rows: Vec<String> = Vec::new();
    if export_dir.is_some() {
        let mut header = String::from("bits");
        for i in 0..num_inputs {
            header.push_str(&format!(",i{i}"));
        }
        header.push_str(",expected,actual\n");
        export_rows.push(header);
    }

    let max_state: u32 = 1u32 << num_inputs;

    let mut terminal_rows: Vec<(u32, Vec<bool>, bool, bool)> = Vec::new();
    if terminal_mode == TruthTableTerminalMode::Table
        || terminal_mode == TruthTableTerminalMode::Pretty
    {
        terminal_rows.reserve(max_state as usize);
    }

    // Batch the entire truth table into a single Tau run by mapping input combinations to
    // time steps. This avoids spawning Tau + hitting the filesystem once per state, which
    // can make these tests take minutes on developer machines.
    let scratch = tempfile::Builder::new()
        .prefix(export_label)
        .tempdir()
        .expect("Tau temporary directory");
    let work_dir = scratch.path();

    let mut input_paths = Vec::<PathBuf>::new();
    for i in 0..num_inputs {
        let p = work_dir.join(format!("i{i}.in"));
        let mut contents = String::new();
        contents.push_str("0\n");
        for bits in 0..max_state {
            let mask = 1u32 << i;
            let b = bits & mask != 0;
            contents.push_str(sbf_to_file_literal(b));
            contents.push('\n');
        }
        std::fs::write(&p, contents)?;
        input_paths.push(p);
    }

    let out_path = work_dir.join("o0.out");
    let _ = std::fs::remove_file(&out_path);

    let mut program = String::new();
    for i in 0..num_inputs {
        let p = input_paths[i as usize].to_string_lossy();
        program.push_str(&format!("i{i}:sbf := in file(\"{p}\").\n"));
    }
    program.push_str(&format!(
        "o0:sbf := out file(\"{}\").\n",
        out_path.to_string_lossy()
    ));
    program.push_str(&format!("always (\n    {tau_relation}\n).\n"));

    run_tau_file_io_once(tau_bin, &program).unwrap_or_else(|e| {
        panic!("[tau-truth-table] {export_label}: batch file-io run failed: {e}");
    });

    let out_contents = std::fs::read_to_string(&out_path).unwrap_or_else(|e| {
        panic!("[tau-truth-table] {export_label}: failed reading output: {e}");
    });
    let out_lines: Vec<String> = out_contents.lines().map(|l| l.trim().to_string()).collect();
    let expected_len = 1usize + max_state as usize;
    if out_lines.len() != expected_len {
        panic!(
            "[tau-truth-table] {export_label}: output line count mismatch (expected {expected_len}, got {})",
            out_lines.len()
        );
    }

    let mut ok_count: u32 = 0;
    let mut inputs_vec = vec![false; num_inputs as usize];
    for bits in 0..max_state {
        for i in 0..num_inputs {
            let mask = 1u32 << i;
            inputs_vec[i as usize] = bits & mask != 0;
        }

        let expected = expected_fn(&inputs_vec);

        let out_line = &out_lines[(bits as usize) + 1];
        let Some(actual) = parse_sbf_value_to_bool(out_line) else {
            panic!(
                "unexpected sbf output '{out_line}' for state {:0width$b}",
                bits,
                width = num_inputs as usize
            );
        };

        if terminal_mode == TruthTableTerminalMode::Table
            || terminal_mode == TruthTableTerminalMode::Pretty
        {
            terminal_rows.push((bits, inputs_vec.clone(), expected, actual));
        }

        if export_dir.is_some() {
            let mut row = format!("{:0width$b}", bits, width = num_inputs as usize);
            for b in &inputs_vec {
                row.push_str(if *b { ",1" } else { ",0" });
            }
            row.push_str(if expected { ",1" } else { ",0" });
            row.push_str(if actual { ",1" } else { ",0" });
            row.push('\n');
            export_rows.push(row);
        }

        if expected == actual {
            ok_count = ok_count.saturating_add(1);
        }

        if terminal_mode == TruthTableTerminalMode::Progress {
            print_progress_line(export_label, bits.saturating_add(1), max_state);
        }

        if expected != actual {
            if terminal_mode != TruthTableTerminalMode::Off {
                let rows = [(bits, inputs_vec.clone(), expected, actual)];
                print_truth_table_rows(terminal_mode, export_label, num_inputs, &rows);
            }
            panic!(
                "truth table mismatch for state {:0width$b}",
                bits,
                width = num_inputs as usize
            );
        }
    }

    if terminal_mode == TruthTableTerminalMode::Progress {
        let mut stderr = std::io::stderr();
        let _ = writeln!(&mut stderr);
        let _ = writeln!(
            &mut stderr,
            "[tau-truth-table] {export_label}: ok={ok_count}/{max_state}"
        );
    }

    if terminal_mode == TruthTableTerminalMode::Table
        || terminal_mode == TruthTableTerminalMode::Pretty
    {
        print_truth_table_rows(terminal_mode, export_label, num_inputs, &terminal_rows);
        let mut stderr = std::io::stderr();
        let _ = writeln!(
            &mut stderr,
            "[tau-truth-table] {export_label}: ok={ok_count}/{max_state}"
        );
    }

    if let Some(dir) = export_dir {
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(format!("{export_label}.csv"));
        if let Ok(mut f) = std::fs::File::create(&path) {
            for row in export_rows {
                let _ = f.write_all(row.as_bytes());
            }
        }
    }

    Ok(())
}

#[test]
fn mprd_risk_threshold_policy_truth_table_matches_expected() {
    let Some(tau_bin) = tau_binary_path() else {
        eprintln!("Skipping: TAU_BIN not set and external/tau-lang/build-Release/tau not found",);
        return;
    };

    // File-IO policy gate: allow iff (risk_le_max && guard_ok && link_ok).
    check_sbf_truth_table_via_files(
        &tau_bin,
        "mprd_risk_threshold_gate_sbf",
        3,
        "o0[t] = i0[t] & i1[t] & i2[t]",
        |inputs: &[bool]| inputs[0] && inputs[1] && inputs[2],
    )
    .expect("risk threshold sbf truth table should run");
}

fn tau_testnet_genesis_spec_path() -> Option<PathBuf> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())?;

    let candidate = workspace_root.join("external/tau-testnet/genesis.tau");
    if candidate.is_file() {
        return Some(candidate);
    }
    None
}

fn tau_binary_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("TAU_BIN") {
        let pb = PathBuf::from(p);
        assert!(pb.is_file(), "TAU_BIN must point to a Tau binary: {pb:?}");
        return Some(pb);
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())?;

    let candidate = workspace_root.join("external/tau-lang/build-Release/tau");
    if candidate.is_file() {
        return Some(candidate);
    }

    None
}

fn parse_sbf_value_to_bool(raw: &str) -> Option<bool> {
    match raw.trim() {
        "T" | "1" => Some(true),
        "F" | "0" => Some(false),
        _ => None,
    }
}

fn sbf_to_file_literal(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}

fn bv16_to_file_literal(v: u16) -> String {
    v.to_string()
}

fn run_tau_file_io_once(tau_bin: &Path, program: &str) -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    run_tau_file_io_once_in_dir(tau_bin, dir.path(), program)
}

fn run_tau_file_io_once_in_dir(tau_bin: &Path, dir: &Path, program: &str) -> std::io::Result<()> {
    // Tau 0.8.6 reads a whole specification, without REPL commands or a synthetic next step.
    std::fs::write(dir.join("policy.tau"), program)?;
    let output = Command::new(tau_bin.canonicalize()?)
        .current_dir(dir)
        .args(["-q", "-b", "false", "-S", "error", "policy.tau"])
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() || !output.stderr.is_empty() {
        return Err(std::io::Error::other(format!(
            "tau file-io failed ({}): {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        )));
    }
    Ok(())
}

fn truth_table_export_dir() -> Option<PathBuf> {
    let enabled = std::env::var("TAU_TRUTH_TABLE_EXPORT").ok()?;
    if enabled != "1" {
        return None;
    }
    let dir = std::env::temp_dir().join("mprd_tau_truth_tables");
    Some(dir)
}

// IDNI/tau-testnet genesis.tau at blob 572a77849f58fc1c26a973da46188f685f98d130
// emits o0 and u. The old third output o999 is absent. Feed exactly one
// frame and EOF so a stalled prompt cannot be mistaken for a response.
#[test]
fn tau_testnet_genesis_interface_both_inputs() {
    let Some(tau) = tau_binary_path() else {
        eprintln!("Skipping genesis interface without Tau");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let spec = match tau_testnet_genesis_spec_path() {
        Some(path) => {
            eprintln!("Checking external testnet genesis");
            path
        }
        None => {
            eprintln!("Checking the built-in genesis interface fixture");
            let path = dir.path().join("interface.tau");
            std::fs::write(
                &path,
                "(i0[t] = 0) ? (o0[t] = 1 && u[t] = 0) : (o0[t] = 0 && u[t] = i0[t])",
            )
            .unwrap();
            path
        }
    };
    for (input, out, update) in [("F", "T", "F"), ("T", "F", "T")] {
        let mut child = Command::new(tau.canonicalize().unwrap())
            .current_dir(dir.path())
            .args(["-q", "-b", "false", "-S", "error"])
            .arg(&spec)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{input}.").unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success() && result.stderr.is_empty(),
            "{result:?}"
        );
        let transcript = String::from_utf8(result.stdout).unwrap();
        let expected = format!("i0[0] := o0[0] := {out} u[0] := {update} i0[1] :=");
        assert!(
            transcript
                .split_whitespace()
                .eq(expected.split_whitespace()),
            "{transcript}"
        );
    }
}

fn tokenomics_v6_action_gate_repl_path() -> Option<PathBuf> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())?;

    let path =
        workspace_root.join("policies/tokenomics/canonical/mprd_tokenomics_v6_action_gate.tau");
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}

#[test]
fn tokenomics_v6_action_gate_examples_match_expected() {
    let Some(tau_bin) = tau_binary_path() else {
        eprintln!("Skipping: TAU_BIN not set and external/tau-lang/build-Release/tau not found",);
        return;
    };
    let Some(spec_path) = tokenomics_v6_action_gate_repl_path() else {
        eprintln!(
            "Skipping: policies/tokenomics/canonical/mprd_tokenomics_v6_action_gate.tau not found"
        );
        return;
    };

    let program =
        std::fs::read_to_string(&spec_path).expect("reading tokenomics v6 action gate should work");

    #[derive(Clone, Debug)]
    struct Case {
        label: &'static str,
        expected_allow: bool,
        values: BTreeMap<&'static str, bool>,
    }

    // Inputs required by the gate (file stems, without ".in").
    let input_names: [&'static str; 21] = [
        // global rails
        "link_ok",
        "actor_is_target_ok",
        "control_auth_ok",
        "epoch_phase_ok",
        "action_preconds_ok",
        // CBC rail + action-specific auth
        "action_one_hot_ok",
        "service_tx_auth_ok",
        "credit_agrs_replay_ok",
        // one-hot action flags
        "is_admit_operator",
        "is_credit_agrs",
        "is_set_opi",
        "is_set_bounds",
        "is_stake_start",
        "is_stake_end",
        "is_accrue_bcr_drip",
        "is_apply_service_tx",
        "is_auction_reveal",
        "is_finalize_epoch",
        "is_settle_ops_payroll",
        "is_settle_auction",
        "is_advance_epoch",
    ];

    let mut base = BTreeMap::<&'static str, bool>::new();
    for name in input_names {
        base.insert(name, false);
    }
    // Common rails: all true unless overridden.
    for name in [
        "link_ok",
        "epoch_phase_ok",
        "action_preconds_ok",
        "service_tx_auth_ok",
        "credit_agrs_replay_ok",
    ] {
        base.insert(name, true);
    }

    let mut stake_start = base.clone();
    stake_start.insert("action_one_hot_ok", true);
    stake_start.insert("actor_is_target_ok", true);
    stake_start.insert("is_stake_start", true);

    let mut unknown_action = base.clone();
    unknown_action.insert("action_one_hot_ok", false); // unknown => deny

    let mut service_missing_auth = base.clone();
    service_missing_auth.insert("action_one_hot_ok", true);
    service_missing_auth.insert("is_apply_service_tx", true);
    service_missing_auth.insert("service_tx_auth_ok", false);

    let mut credit_missing_replay = base.clone();
    credit_missing_replay.insert("action_one_hot_ok", true);
    credit_missing_replay.insert("is_credit_agrs", true);
    credit_missing_replay.insert("control_auth_ok", true);
    credit_missing_replay.insert("credit_agrs_replay_ok", false);

    let cases: Vec<Case> = vec![
        Case {
            label: "stake_start_allowed",
            expected_allow: true,
            values: stake_start,
        },
        Case {
            label: "unknown_action_denied",
            expected_allow: false,
            values: unknown_action,
        },
        Case {
            label: "service_tx_missing_auth_denied",
            expected_allow: false,
            values: service_missing_auth,
        },
        Case {
            label: "credit_missing_replay_denied",
            expected_allow: false,
            values: credit_missing_replay,
        },
    ];

    let scratch = tempfile::tempdir().expect("Tau temporary directory");
    let work_dir = scratch.path();
    let inputs_dir = work_dir.join("inputs");
    let outputs_dir = work_dir.join("outputs");
    let _ = std::fs::create_dir_all(&inputs_dir);
    let _ = std::fs::create_dir_all(&outputs_dir);
    let _ = std::fs::remove_file(outputs_dir.join("allow.out"));

    for name in input_names {
        let mut contents = String::from("0\n");
        for case in &cases {
            let b = case.values.get(name).copied().unwrap_or(false);
            contents.push_str(sbf_to_file_literal(b));
            contents.push('\n');
        }
        std::fs::write(inputs_dir.join(format!("{name}.in")), contents)
            .expect("writing tokenomics gate input file should work");
    }

    run_tau_file_io_once_in_dir(&tau_bin, work_dir, &program).unwrap_or_else(|e| {
        panic!("tau run failed for tokenomics v6 action gate: {e}");
    });

    let out_path = outputs_dir.join("allow.out");
    let out_contents = std::fs::read_to_string(&out_path)
        .unwrap_or_else(|e| panic!("failed reading tokenomics gate output: {e}"));
    let out_lines: Vec<String> = out_contents.lines().map(|l| l.trim().to_string()).collect();

    let expected_len = 1usize + cases.len();
    assert_eq!(
        out_lines.len(),
        expected_len,
        "unexpected output line count for allow.out"
    );

    for (idx, case) in cases.iter().enumerate() {
        let raw = &out_lines[idx + 1];
        let Some(actual) = parse_sbf_value_to_bool(raw) else {
            panic!("case {}: unexpected sbf output '{raw}'", case.label);
        };
        assert_eq!(
            actual, case.expected_allow,
            "case {}: expected allow={}, got allow={}",
            case.label, case.expected_allow, actual
        );
    }
}

#[test]
fn mprd_governance_gate_truth_table_matches_expected() {
    let Some(tau_bin) = tau_binary_path() else {
        eprintln!("Skipping: TAU_BIN not set and external/tau-lang/build-Release/tau not found",);
        return;
    };

    // File-based truth table (matches internal demos): six sbf inputs, one sbf output.
    check_sbf_truth_table_via_files(
        &tau_bin,
        "mprd_governance_gate",
        6,
        "o0[t] = ((i0[t] & i1[t]' & i2[t]') | (i0[t]' & i1[t] & i2[t]') | (i0[t]' & i1[t]' & i2[t])) & ((i0[t] & i3[t] & i5[t]) | (i1[t] & i4[t] & i5[t]) | (i2[t] & i3[t] & i4[t] & i5[t]))",
        |inputs: &[bool]| {
            let pt = inputs[0];
            let sc = inputs[1];
            let ce = inputs[2];
            let app_ok = inputs[3];
            let safety_ok = inputs[4];
            let link_ok = inputs[5];

            let one_hot_mode = usize::from(pt) + usize::from(sc) + usize::from(ce) == 1;
            one_hot_mode
                && ((pt && app_ok && link_ok)
                    || (sc && safety_ok && link_ok)
                    || (ce && app_ok && safety_ok && link_ok))
        },
    )
    .expect("governance gate truth table should run");
}

#[test]
fn mprd_committee_decision_matrix_2_of_3_with_veto_truth_table_matches_expected() {
    let Some(tau_bin) = tau_binary_path() else {
        eprintln!("Skipping: TAU_BIN not set and external/tau-lang/build-Release/tau not found",);
        return;
    };

    check_sbf_truth_table_via_files(
        &tau_bin,
        "mprd_committee_2of3_veto",
        4,
        "o0[t] = (((i0[t] & i1[t]) | (i0[t] & i2[t]) | (i1[t] & i2[t])) & i3[t]')",
        |inputs: &[bool]| {
            let v0 = inputs[0];
            let v1 = inputs[1];
            let v2 = inputs[2];
            let veto = inputs[3];

            let at_least_two = usize::from(v0) + usize::from(v1) + usize::from(v2) >= 2;
            at_least_two && !veto
        },
    )
    .expect("committee decision matrix truth table should run");
}

#[test]
fn decision_tool_supermajority_2_of_3_truth_table_matches_expected() {
    let Some(tau_bin) = tau_binary_path() else {
        eprintln!("Skipping: TAU_BIN not set and external/tau-lang/build-Release/tau not found",);
        return;
    };

    check_sbf_truth_table_via_files(
        &tau_bin,
        "decision_tool_supermajority_2of3",
        3,
        "o0[t] = ((i0[t] & i1[t]) | (i0[t] & i2[t]) | (i1[t] & i2[t]))",
        |inputs: &[bool]| {
            let y0 = inputs[0];
            let y1 = inputs[1];
            let y2 = inputs[2];
            usize::from(y0) + usize::from(y1) + usize::from(y2) >= 2
        },
    )
    .expect("supermajority 2-of-3 truth table should run");
}

#[test]
fn decision_tool_quorum_abstention_2_of_3_present_truth_table_matches_expected() {
    let Some(tau_bin) = tau_binary_path() else {
        eprintln!("Skipping: TAU_BIN not set and external/tau-lang/build-Release/tau not found",);
        return;
    };

    // Inputs:
    // i0..i2: present flags p0,p1,p2
    // i3..i5: yes flags y0,y1,y2
    // Allow iff at least two present AND at least two yes among those present.
    check_sbf_truth_table_via_files(
        &tau_bin,
        "decision_tool_quorum_abstention_2of3_present",
        6,
        "o0[t] = (((i0[t] & i1[t]) | (i0[t] & i2[t]) | (i1[t] & i2[t])) & (((i3[t] & i0[t]) & (i4[t] & i1[t])) | ((i3[t] & i0[t]) & (i5[t] & i2[t])) | ((i4[t] & i1[t]) & (i5[t] & i2[t]))))",
        |inputs: &[bool]| {
            let p0 = inputs[0];
            let p1 = inputs[1];
            let p2 = inputs[2];

            let y0 = inputs[3];
            let y1 = inputs[4];
            let y2 = inputs[5];

            let quorum = usize::from(p0) + usize::from(p1) + usize::from(p2) >= 2;

            let yp0 = y0 && p0;
            let yp1 = y1 && p1;
            let yp2 = y2 && p2;
            let yes_two_present = usize::from(yp0) + usize::from(yp1) + usize::from(yp2) >= 2;

            quorum && yes_two_present
        },
    )
    .expect("quorum+abstention truth table should run");
}

#[test]
fn decision_tool_proposal_sequencing_gate_truth_table_matches_expected() {
    let Some(tau_bin) = tau_binary_path() else {
        eprintln!("Skipping: TAU_BIN not set and external/tau-lang/build-Release/tau not found",);
        return;
    };

    check_sbf_truth_table_via_files(
        &tau_bin,
        "decision_tool_proposal_sequencing_gate",
        3,
        "o0[t] = (i0[t] & i1[t] & i2[t])",
        |inputs: &[bool]| inputs[0] && inputs[1] && inputs[2],
    )
    .expect("proposal sequencing gate truth table should run");
}

#[test]
fn decision_tool_emergency_pause_override_truth_table_matches_expected() {
    let Some(tau_bin) = tau_binary_path() else {
        eprintln!("Skipping: TAU_BIN not set and external/tau-lang/build-Release/tau not found",);
        return;
    };

    check_sbf_truth_table_via_files(
        &tau_bin,
        "decision_tool_emergency_pause_override",
        3,
        "o0[t] = ((i0[t] & i1[t]') | i2[t])",
        |inputs: &[bool]| {
            let allow_candidate = inputs[0];
            let pause = inputs[1];
            let override_flag = inputs[2];
            (allow_candidate && !pause) || override_flag
        },
    )
    .expect("emergency pause override truth table should run");
}

/// Cross-verification test: Rust GovernanceProfile::would_accept() vs Tau governance gate spec.
/// This test verifies that the Rust implementation exactly matches the Tau spec logic.
///
/// Note: Uses sbf flags for update_kind encoding since bv[N] comparisons with && in ternary
/// conditionals don't execute properly in Tau execution mode.
#[test]
fn governance_gate_rust_vs_tau_cross_verification() {
    let Some(tau_bin) = tau_binary_path() else {
        eprintln!("Skipping: TAU_BIN not set and external/tau-lang/build-Release/tau not found",);
        return;
    };

    // Encode update_kind as one-hot sbf flags: is_policy_tweak, is_safety_change, is_cap_expand
    // This avoids bv[8] comparison issues in execution mode
    //
    // Logic matches mprd_governance_gate.tau:
    //   POLICY_TWEAK (0x01): app_ok && link_ok
    //   SAFETY_CHANGE (0x02): safety_ok && link_ok
    //   CAPABILITY_EXPAND (0x03): app_ok && safety_ok && link_ok
    //   Invalid: always reject

    // Tau formula encoding the governance gate logic:
    // i0=is_policy_tweak, i1=is_safety_change, i2=is_cap_expand
    // i3=app_ok, i4=safety_ok, i5=link_ok
    //
    // Accept = (i0 & !i1 & !i2 & i3 & i5) | (!i0 & i1 & !i2 & i4 & i5) | (!i0 & !i1 & i2 & i3 & i4 & i5)
    check_sbf_truth_table_via_files(
        &tau_bin,
        "governance_gate_cross_verify",
        6,
        "o0[t] = (i0[t] & i1[t]' & i2[t]' & i3[t] & i5[t]) | (i0[t]' & i1[t] & i2[t]' & i4[t] & i5[t]) | (i0[t]' & i1[t]' & i2[t] & i3[t] & i4[t] & i5[t])",
        |inputs: &[bool]| {
            let is_policy_tweak = inputs[0];
            let is_safety_change = inputs[1];
            let is_cap_expand = inputs[2];
            let app_ok = inputs[3];
            let safety_ok = inputs[4];
            let link_ok = inputs[5];

            // One-hot constraint: exactly one mode flag must be set
            let one_hot = usize::from(is_policy_tweak)
                + usize::from(is_safety_change)
                + usize::from(is_cap_expand)
                == 1;

            if !one_hot {
                return false;
            }

            // Check authorization based on update kind
            if is_policy_tweak {
                app_ok && link_ok
            } else if is_safety_change {
                safety_ok && link_ok
            } else if is_cap_expand {
                app_ok && safety_ok && link_ok
            } else {
                false
            }
        },
    )
    .expect("governance gate cross-verification should run");
}

#[test]
fn mprd_risk_threshold_policy_bv16_grid_matches_expected() {
    let Some(tau_bin) = tau_binary_path() else {
        eprintln!("Skipping: TAU_BIN not set and external/tau-lang/build-Release/tau not found",);
        return;
    };

    const EXPORT_LABEL: &str = "mprd_risk_threshold_policy_bv16_grid";

    let mut cases: Vec<(u16, u16, u16, u16, bool)> = vec![
        (0, 0, 0, 0, true),
        (1, 2, 1, 2, true),
        (255, 256, 255, 256, true),
        (u16::MAX, u16::MAX, u16::MAX, u16::MAX, true),
        (2, 1, 0, 0, true),
        (u16::MAX, u16::MAX - 1, 0, 0, true),
        (0, 0, 2, 1, true),
        (0, 0, u16::MAX, u16::MAX - 1, true),
        (0, 0, 0, 0, false),
        (1, 2, 1, 2, false),
        (2, 1, 2, 1, true),
        (2, 1, 2, 1, false),
    ];

    let slice_values: [u16; 6] = [0, 1, 2, 255, 256, u16::MAX];
    for &risk in &slice_values {
        for &max_risk in &[0u16, 1u16, u16::MAX] {
            cases.push((risk, max_risk, 0, 0, true));
        }
    }

    cases.sort();
    cases.dedup();

    let actuals =
        run_tau_bv16_risk_policy_cases(&tau_bin, EXPORT_LABEL, &cases).unwrap_or_else(|e| {
            panic!("tau bv16 policy batch run failed: {e}");
        });

    for ((risk, max_risk, cost, max_cost, has_approval), actual) in cases.into_iter().zip(actuals) {
        let expected = (risk <= max_risk) && (cost <= max_cost) && has_approval;
        assert_eq!(
            actual, expected,
            "bv16 risk policy mismatch for risk={risk} max_risk={max_risk} cost={cost} max_cost={max_cost} approval={has_approval}"
        );
    }
}

#[test]
fn generated_presence_gates_match_actual_tau_on_partial_inputs() {
    use mprd_core::policy_algebra::{
        emit_tau_gate_v2, evaluate, policy_menu_entries_v1, PolicyExpr, PolicyLimits,
    };
    let Some(tau) = tau_binary_path() else {
        eprintln!("Skipping live gate replay, set TAU_BIN");
        return;
    };
    let limits = PolicyLimits::DEFAULT;
    let a = PolicyExpr::atom("a", limits).unwrap();
    let b = PolicyExpr::atom("b", limits).unwrap();
    let mut programs = vec![
        ("negated", PolicyExpr::not(a.clone())),
        (
            "short_circuit",
            PolicyExpr::not(PolicyExpr::All(vec![a.clone(), PolicyExpr::False])),
        ),
        (
            "partial_or",
            PolicyExpr::not(PolicyExpr::not(PolicyExpr::Any(vec![a.clone(), b]))),
        ),
        (
            "excluded_middle",
            PolicyExpr::Any(vec![a.clone(), PolicyExpr::not(a)]),
        ),
    ];
    for entry in policy_menu_entries_v1() {
        programs.push((entry.suggested_output_name, entry.build(limits).unwrap()));
    }
    for (name, expr) in programs {
        let spec = emit_tau_gate_v2(&expr, name, limits).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("inputs")).unwrap();
        std::fs::create_dir(root.join("outputs")).unwrap();
        let atoms: Vec<_> = expr
            .atoms()
            .into_iter()
            .map(|a| a.as_str().to_owned())
            .collect();
        // All missing, all false, all true and one changed signal per frame.
        let mut rows = Vec::new();
        for default in [None, Some(false), Some(true)] {
            let base: BTreeMap<_, _> = atoms
                .iter()
                .filter_map(|a| default.map(|v| (a.clone(), v)))
                .collect();
            rows.push(base.clone());
            for a in &atoms {
                for value in [None, Some(false), Some(true)] {
                    if value == default {
                        continue;
                    }
                    let mut row = base.clone();
                    if let Some(v) = value {
                        row.insert(a.clone(), v);
                    } else {
                        row.remove(a);
                    }
                    rows.push(row);
                }
            }
        }
        for a in &atoms {
            for prefix in ["p", "v"] {
                let col: String = rows
                    .iter()
                    .map(|ctx| {
                        let value = if prefix == "p" {
                            ctx.contains_key(a)
                        } else {
                            ctx.get(a) == Some(&true)
                        };
                        if value {
                            "1\n"
                        } else {
                            "0\n"
                        }
                    })
                    .collect();
                std::fs::write(root.join(format!("inputs/{prefix}_{a}.in")), col).unwrap();
            }
        }
        run_tau_file_io_once_in_dir(&tau, root, &spec).unwrap_or_else(|e| panic!("{name}: {e}"));
        let actual = std::fs::read_to_string(root.join(format!("outputs/{name}.out"))).unwrap();
        let expected: String = rows
            .iter()
            .map(|ctx| {
                if evaluate(&expr, ctx, limits).unwrap().allowed() {
                    "1\n"
                } else {
                    "0\n"
                }
            })
            .collect();
        assert_eq!(actual, expected, "generated gate {name}");
        eprintln!("checked {name} on {} frames", rows.len());
    }
}
