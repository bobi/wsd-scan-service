use std::path::{Path, PathBuf};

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

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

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
