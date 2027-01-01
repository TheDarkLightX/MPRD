//! `mprd policy` command implementations

use anyhow::{Context, Result};
use std::fs;
use std::path::PathBuf;

use super::load_config;
use mprd_adapters::storage::{LocalPolicyStorage, PolicyStorage};

pub fn add(file: PathBuf, name: Option<String>, config_path: Option<PathBuf>) -> Result<()> {
    let config = load_config(config_path)?;

    // Read policy file
    let policy_bytes = fs::read(&file)
        .with_context(|| format!("Failed to read policy file: {}", file.display()))?;

    // Create storage
    let storage_dir = config
        .policy_storage
        .local_dir
        .unwrap_or_else(|| PathBuf::from(".mprd/policies"));

    let storage =
        LocalPolicyStorage::new(&storage_dir).context("Failed to initialize policy storage")?;

    // Store policy
    let hash = storage
        .store(&policy_bytes)
        .context("Failed to store policy")?;

    let hash_hex = hex::encode(hash.0);

    println!("✅ Policy added successfully");
    println!();
    println!("   Hash: {}", hash_hex);
    println!("   Size: {} bytes", policy_bytes.len());
    if let Some(n) = name {
        println!("   Name: {}", n);
    }
    println!();
    println!("Use this hash with: mprd run --policy {}", hash_hex);

    Ok(())
}

pub fn list(format: String, config_path: Option<PathBuf>) -> Result<()> {
    let config = load_config(config_path)?;

    let storage_dir = config
        .policy_storage
        .local_dir
        .unwrap_or_else(|| PathBuf::from(".mprd/policies"));

    let storage =
        LocalPolicyStorage::new(&storage_dir).context("Failed to initialize policy storage")?;

    let hashes = storage.list().context("Failed to list policies")?;

    if format == "json" {
        let json_hashes: Vec<String> = hashes.iter().map(|h| hex::encode(h.0)).collect();
        println!("{}", serde_json::to_string_pretty(&json_hashes)?);
        return Ok(());
    }

    if hashes.is_empty() {
        println!("No policies found.");
        println!();
        println!("Add a policy with: mprd policy add --file <policy.tau>");
        return Ok(());
    }

    println!("📋 Stored Policies ({} total)", hashes.len());
    println!();
    for hash in &hashes {
        println!("   {}", hex::encode(hash.0));
    }

    Ok(())
}

pub fn get(hash_hex: String, format: String, config_path: Option<PathBuf>) -> Result<()> {
    let config = load_config(config_path)?;

    let storage_dir = config
        .policy_storage
        .local_dir
        .unwrap_or_else(|| PathBuf::from(".mprd/policies"));

    let storage =
        LocalPolicyStorage::new(&storage_dir).context("Failed to initialize policy storage")?;

    // Parse hash
    let hash_bytes = hex::decode(&hash_hex).context("Invalid hash hex")?;

    if hash_bytes.len() != 32 {
        anyhow::bail!("Hash must be 32 bytes (64 hex characters)");
    }

    let mut arr = [0u8; 32];
    arr.copy_from_slice(&hash_bytes);
    let hash = mprd_core::Hash32(arr);

    // Retrieve policy
    let policy_bytes = storage
        .retrieve(&hash)
        .context("Failed to retrieve policy")?
        .ok_or_else(|| anyhow::anyhow!("Policy not found: {}", hash_hex))?;

    if format == "raw" {
        // Output raw bytes
        std::io::Write::write_all(&mut std::io::stdout(), &policy_bytes)?;
    } else {
        // Try to parse as UTF-8, fallback to base64
        match String::from_utf8(policy_bytes.clone()) {
            Ok(text) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "hash": hash_hex,
                        "size": policy_bytes.len(),
                        "content": text,
                    })
                );
            }
            Err(_) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "hash": hash_hex,
                        "size": policy_bytes.len(),
                        "content_base64": base64_encode(&policy_bytes)?,
                    })
                );
            }
        }
    }

    Ok(())
}

/// Ask the native frontend to generate an artifact in a disposable directory.
/// Generation checks parsing and lowering. It never compiles or runs the output.
pub fn validate(file: PathBuf, config_path: Option<PathBuf>) -> Result<()> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use wait_timeout::ChildExt;
    const MAX_SPEC: u64 = 1 << 20;
    let mut spec = String::new();
    fs::File::open(&file)
        .with_context(|| format!("Failed to open {}", file.display()))?
        .take(MAX_SPEC + 1)
        .read_to_string(&mut spec)
        .context("Expected a UTF-8 Tau specification")?;
    if spec.trim().is_empty() || spec.len() as u64 > MAX_SPEC {
        anyhow::bail!("Expected a nonempty Tau specification of at most 1 MiB");
    }
    let config = load_config(config_path)?;
    let mut binary = PathBuf::from(
        config
            .tau_binary
            .or_else(|| std::env::var("TAU_BIN").ok())
            .unwrap_or_else(|| "tau".into()),
    );
    if binary.components().count() > 1 {
        binary = binary.canonicalize().context("Cannot resolve Tau binary")?;
    }
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    fs::write(root.join("policy.tau"), spec)?;
    let diagnostic = root.join("diagnostic");
    let mut child = Command::new(binary)
        .args([
            "-q",
            "-b",
            "false",
            "-S",
            "error",
            "policy.tau",
            "gen",
            "-o",
            "artifact",
        ])
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&diagnostic)?)
        .spawn()
        .context("Failed to start Tau 0.8.6. Configure TAU_BIN or install Tau")?;
    let status = match child.wait_timeout(Duration::from_secs(30)) {
        Ok(Some(status)) => status,
        result => {
            let _ = child.kill();
            let _ = child.wait();
            result.context("Tau wait failed")?;
            anyhow::bail!("Tau generation exceeded 30 seconds");
        }
    };
    let mut msg = Vec::new();
    fs::File::open(diagnostic)?
        .take(4096)
        .read_to_end(&mut msg)?;
    if !status.success()
        || !msg.is_empty()
        || !root.join("artifact/.tau-artifact").is_file()
        || !root.join("artifact/main.cpp").is_file()
    {
        anyhow::bail!(
            "Tau generation failed ({status}) {}",
            String::from_utf8_lossy(&msg).trim()
        );
    }
    println!(
        "Tau generated an artifact for {}. Behavioral checks are separate.",
        file.display()
    );
    Ok(())
}

fn base64_encode(data: &[u8]) -> Result<String> {
    use std::io::Write;
    let mut buf = Vec::new();
    {
        let mut encoder =
            base64::write::EncoderWriter::new(&mut buf, &base64::engine::general_purpose::STANDARD);
        encoder
            .write_all(data)
            .context("Failed to base64-encode policy bytes")?;
    }
    String::from_utf8(buf).context("Base64 output was not valid UTF-8")
}
