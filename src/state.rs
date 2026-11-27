use anyhow::{Context, Result};
use directories::ProjectDirs;
use std::path::{Path, PathBuf};
use std::{env, fs};

/// Resolve the data directory holding `session.json`, `device_id`, and
/// auto-exported Sparkle files.
///
/// Resolution order:
/// 1. Explicit `--data-dir` / `XMU_SECURE_LINK_DATA_DIR`.
/// 2. Portable `<exe_dir>/data` when the executable's directory is writable.
/// 3. OS per-user local data directory (`%LOCALAPPDATA%\MySecureLinkRs\data`).
pub fn resolve_data_dir(custom: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = custom {
        let abs = std::path::absolute(dir)
            .with_context(|| format!("cannot resolve data dir {}", dir.display()))?;
        fs::create_dir_all(&abs)
            .with_context(|| format!("cannot create data dir {}", abs.display()))?;
        return Ok(abs);
    }

    if let Some(portable) = try_portable_dir() {
        return Ok(portable);
    }

    let dirs = ProjectDirs::from("", "", "MySecureLinkRs").context("cannot resolve data dir")?;
    let path = dirs.data_local_dir().to_path_buf();
    fs::create_dir_all(&path)?;
    Ok(path)
}

fn try_portable_dir() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    let portable = exe_dir.join("data");
    fs::create_dir_all(&portable).ok()?;
    // Verify the directory is actually writable (e.g. not under read-only Program Files).
    tempfile::NamedTempFile::new_in(&portable).ok()?;
    Some(portable)
}
