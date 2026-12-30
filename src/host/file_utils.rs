use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// RAII guard that removes a temporary file on drop unless disarmed via [`Self::into_path`].
#[derive(Debug)]
pub struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub fn path(&self) -> &Path {
        self.path
            .as_deref()
            .expect("TempFileGuard path already taken")
    }

    pub fn into_path(mut self) -> PathBuf {
        self.path.take().expect("TempFileGuard path already taken")
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// RAII guard that recursively removes a temporary directory on drop.
#[derive(Debug)]
pub struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    pub fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// Atomically moves `source_path` to `initial_path`, appending `-1`, `-2`, ... if the target
/// already exists, without TOCTOU races.
///
/// Uses `hard_link` + `remove_file` on the same filesystem, falling back to `create_new` + copy
/// across mount boundaries (e.g. `/tmp` to `/app/scans`) and cleaning up partial files on error.
pub fn move_to_unique_file(source_path: &Path, initial_path: &Path) -> Result<PathBuf> {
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

    let mut counter: u32 = 0;
    loop {
        let candidate = if counter == 0 {
            initial_path.to_path_buf()
        } else {
            dir.join(format!("{stem}-{counter}{ext}"))
        };
        counter = counter
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Exhausted unique filename attempts for {}", initial_path.display()))?;

        match std::fs::hard_link(source_path, &candidate) {
            Ok(()) => {
                let _ = std::fs::remove_file(source_path);
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(link_err) => {
                // Cross-device (EXDEV) or filesystem without hard-link support: atomically create
                // a new destination file with O_CREAT | O_EXCL and stream-copy the contents.
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&candidate)
                {
                    Ok(mut dst_file) => {
                        let dst_guard = TempFileGuard::new(candidate);
                        let mut src_file = File::open(source_path).with_context(|| {
                            format!(
                                "Failed to open source {} after hard_link error ({link_err})",
                                source_path.display()
                            )
                        })?;
                        io::copy(&mut src_file, &mut dst_file).with_context(|| {
                            format!(
                                "Failed to copy {} to {} after hard_link error ({link_err})",
                                source_path.display(),
                                dst_guard.path().display()
                            )
                        })?;
                        drop(dst_file);
                        let final_path = dst_guard.into_path();
                        let _ = std::fs::remove_file(source_path);
                        return Ok(final_path);
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(open_err) => {
                        return Err(open_err).with_context(|| {
                            format!(
                                "Failed to move ({link_err}) or create unique file {}",
                                candidate.display()
                            )
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;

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

    #[test]
    fn move_to_unique_file_is_race_free_under_concurrency() {
        let dir = Arc::new(tempdir().unwrap());
        let mut handles = Vec::new();

        for idx in 0..16 {
            let dir = Arc::clone(&dir);
            handles.push(std::thread::spawn(move || {
                let src = dir.path().join(format!("src-{idx}.tmp"));
                std::fs::write(&src, format!("payload-{idx}")).unwrap();
                move_to_unique_file(&src, &dir.path().join("scan.jpg")).unwrap()
            }));
        }

        let paths: HashSet<PathBuf> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(paths.len(), 16);
    }

    #[test]
    fn temp_file_guard_deletes_on_drop_unless_disarmed() {
        let dir = tempdir().unwrap();
        let doomed = dir.path().join("doomed.tmp");
        std::fs::write(&doomed, "bye").unwrap();
        {
            let _guard = TempFileGuard::new(doomed.clone());
        }
        assert!(!doomed.exists());

        let kept = dir.path().join("kept.tmp");
        std::fs::write(&kept, "stay").unwrap();
        let returned = {
            let guard = TempFileGuard::new(kept.clone());
            guard.into_path()
        };
        assert_eq!(returned, kept);
        assert!(kept.exists());
    }
}
