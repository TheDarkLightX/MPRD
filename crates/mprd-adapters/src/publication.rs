//! Immutable files in an operator-owned directory on one local filesystem.
//! The final name becomes visible only after the complete file is synced.
use mprd_core::{MprdError, Result};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

fn io(err: std::io::Error) -> MprdError {
    MprdError::ExecutionError(format!("immutable record: {err}"))
}

pub(crate) fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata().map_err(io)?;
    if !meta.is_file() || meta.len() > limit {
        return Err(MprdError::ExecutionError(format!(
            "invalid record {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(io)?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 != meta.len() {
        return Err(MprdError::ExecutionError("record length changed".into()));
    }
    Ok(bytes)
}

/// Return false on a lost race. The caller must validate any prior record.
pub(crate) fn publish(path: &Path, bytes: &[u8]) -> Result<bool> {
    let parent = path
        .parent()
        .ok_or_else(|| MprdError::ExecutionError("missing record directory".into()))?;
    fs::create_dir_all(parent).map_err(io)?;
    if !parent.symlink_metadata().map_err(io)?.is_dir() {
        return Err(MprdError::ExecutionError(
            "expected a real record directory".into(),
        ));
    }
    let mut staged = tempfile::NamedTempFile::new_in(parent).map_err(io)?;
    staged.write_all(bytes).map_err(io)?;
    staged.as_file().sync_all().map_err(io)?;
    let created = match staged.persist_noclobber(path) {
        Ok(_) => true,
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(io(e.error)),
    };
    #[cfg(unix)]
    {
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(io)?;
        // Persist a newly created policy/workflow directory under its root.
        if let Some(root) = parent.parent().filter(|r| !r.as_os_str().is_empty()) {
            File::open(root)
                .and_then(|dir| dir.sync_all())
                .map_err(io)?;
        }
    }
    Ok(created)
}
