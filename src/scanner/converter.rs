use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use tracing::warn;
use uuid::Uuid;

use crate::config::ConverterConfig;
use crate::host::file_utils::TempFileGuard;
use crate::scanner::process::{replace_named_parameters, run_process};

pub const DEFAULT_IMAGE_CONVERTER: &str = "default";

#[derive(Debug, Clone)]
pub struct ImageConverterService {
    base_dir: String,
}

impl ImageConverterService {
    pub fn new(base_dir: impl Into<String>) -> Self {
        let mut dir = base_dir.into();
        if !dir.is_empty() && !dir.ends_with('/') {
            dir.push('/');
        }
        Self { base_dir: dir }
    }

    pub fn from_current_dir() -> Self {
        let dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned()))
            .filter(|d| Path::new(d).join("scripts").exists())
            .or_else(|| {
                std::env::current_dir()
                    .ok()
                    .map(|d| d.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| ".".to_string());
        Self::new(dir)
    }

    /// Runs the named converter (`None` = `"default"`) on `input_path`.
    /// Takes ownership of `input_path` and returns the resulting file path.
    pub async fn transform(
        &self,
        input_path: PathBuf,
        name: Option<&str>,
        converters: Option<&HashMap<String, ConverterConfig>>,
        timeout: Duration,
    ) -> Result<PathBuf> {
        let input_guard = TempFileGuard::new(input_path);
        let converter = resolve_converter(name, converters);
        let suffix = converter
            .and_then(|c| c.ext.as_deref())
            .filter(|e| !e.is_empty())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();

        let Some(program) = converter
            .and_then(|c| c.command.as_deref())
            .filter(|p| !p.is_empty())
        else {
            if suffix.is_empty() {
                return Ok(input_guard.into_path());
            }
            let target = PathBuf::from(format!("{}{}", input_guard.path().display(), suffix));
            tokio::fs::rename(input_guard.path(), &target)
                .await
                .context("Failed to rename image with converter extension")?;
            let _ = input_guard.into_path();
            return Ok(target);
        };

        let temp_dir = std::env::temp_dir();
        let output_guard = TempFileGuard::new(
            temp_dir.join(format!("scan-transform-image-output-{}{}", Uuid::new_v4(), suffix)),
        );

        let mut params = HashMap::new();
        params.insert("InputPath", input_guard.path().to_string_lossy().into_owned());
        params.insert(
            "OutputPath",
            output_guard.path().to_string_lossy().into_owned(),
        );
        params.insert("BaseDir", self.base_dir.clone());

        let args: Vec<String> = converter
            .map(|c| {
                c.args
                    .iter()
                    .map(|a| replace_named_parameters(a, &params))
                    .collect()
            })
            .unwrap_or_default();

        let result = run_process(program, &args, &temp_dir, "ImageConverter", timeout).await;
        let _ = tokio::fs::remove_file(input_guard.path()).await;
        let _ = input_guard.into_path();

        result?;
        Ok(output_guard.into_path())
    }
}

fn resolve_converter<'a>(
    name: Option<&str>,
    converters: Option<&'a HashMap<String, ConverterConfig>>,
) -> Option<&'a ConverterConfig> {
    let key = name.filter(|n| !n.is_empty()).unwrap_or(DEFAULT_IMAGE_CONVERTER);

    if let Some(found) = converters.and_then(|map| map.get(key)) {
        return Some(found);
    }

    if key != DEFAULT_IMAGE_CONVERTER {
        warn!(
            name = key,
            "ImageConverter is not defined for the active scan backend, image is not converted"
        );
    }

    None
}
