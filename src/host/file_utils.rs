use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Moves `source_path` to `initial_path`, appending `-1`, `-2`, ... if the target already exists.
/// Falls back to copy + remove when moving across filesystems (e.g., `/tmp` to `/app/scans`).
pub fn move_to_unique_file(source_path: &Path, initial_path: &Path) -> Result<PathBuf> {
    let unique_path = get_unique_file_path(initial_path)?;

    match std::fs::rename(source_path, &unique_path) {
        Ok(()) => Ok(unique_path),
        Err(rename_err) => {
            // Cross-device link (EXDEV) or mount boundary fallback
            std::fs::copy(source_path, &unique_path).with_context(|| {
                format!(
                    "Failed to move ({rename_err}) or copy {} to {}",
                    source_path.display(),
                    unique_path.display()
                )
            })?;
            let _ = std::fs::remove_file(source_path);
            Ok(unique_path)
        }
    }
}

fn get_unique_file_path(initial_path: &Path) -> Result<PathBuf> {
    let Some(dir) = initial_path.parent() else {
        bail!("Invalid file path: {}", initial_path.display());
    };
    let Some(stem) = initial_path.file_stem().and_then(|s| s.to_str()) else {
        bail!("Invalid file path: {}", initial_path.display());
    };
    let ext = initial_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();

    let mut candidate = initial_path.to_path_buf();
    let mut counter: u32 = 1;

    while candidate.exists() {
        candidate = dir.join(format!("{stem}-{counter}{ext}"));
        counter += 1;
    }

    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn move_to_unique_file_moves_and_avoids_collisions() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("scan.jpg");

        let src1 = dir.path().join("s1.tmp");
        std::fs::write(&src1, "first").unwrap();
        assert_eq!(move_to_unique_file(&src1, &target).unwrap(), target);
        assert!(!src1.exists());

        let src2 = dir.path().join("s2.tmp");
        std::fs::write(&src2, "second").unwrap();
        assert_eq!(
            move_to_unique_file(&src2, &target).unwrap(),
            dir.path().join("scan-1.jpg")
        );

        let src3 = dir.path().join("s3.tmp");
        std::fs::write(&src3, "third").unwrap();
        let third = move_to_unique_file(&src3, &target).unwrap();
        assert_eq!(third, dir.path().join("scan-2.jpg"));
        assert_eq!(std::fs::read_to_string(third).unwrap(), "third");
    }
}
