//! Which program a plug-in is.

use std::path::{absolute, Path, PathBuf};
use std::{env, fs};

use crate::{Error, PluginConfig};

/// Comes with every release and needs no entry.
pub(crate) const LLM_CLASSIFY: &str = "llm-classify";

impl PluginConfig {
    /// The program as it is now. `llm-classify` may see the names that 0.8.1 read.
    pub fn new(name: &str, path: &Path) -> Result<Self, Error> {
        let bad = |e: String| Error::new(format!("plug-in {name:?}: {}: {e}", path.display()));
        let program = fs::read(path).map_err(|e| bad(e.to_string()))?;
        let env: &[&str] = match name {
            LLM_CLASSIFY => &[
                "TYPESAFE_API_KEY",
                "TYPESAFE_BASE_URL",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "NO_PROXY",
                "http_proxy",
                "https_proxy",
                "no_proxy",
                "SSL_CERT_FILE",
                "SSL_CERT_DIR",
            ],
            _ => &[],
        };
        Ok(Self {
            name: name.to_owned(),
            path: path
                .to_str()
                .ok_or_else(|| bad("path is not UTF-8".into()))?
                .to_owned(),
            sha256: tg_audit::sha256_prefixed(&program)["sha256:".len()..].to_owned(),
            env: env.iter().map(|&s| s.to_owned()).collect(),
            time_ms: 0,
            max_output: 0,
        })
    }

    /// The value of the option `-plugin NAME=PATH`.
    pub fn from_option(text: &str) -> Result<Self, Error> {
        match text.split_once('=') {
            Some((name, path)) if !name.is_empty() && !path.is_empty() => Self::new(
                name,
                &absolute(path).map_err(|e| Error::new(e.to_string()))?,
            ),
            _ => Err(Error::new(format!("-plugin needs NAME=PATH, not {text:?}"))),
        }
    }
}

/// The folder of the running program, `Settings::program_dir`.
pub fn program_dir() -> PathBuf {
    let real = |p: PathBuf| {
        if cfg!(unix) {
            fs::canonicalize(p)
        } else {
            Ok(p)
        }
    };
    let program = env::current_exe().and_then(real).unwrap_or_default();
    program.parent().map(Path::to_path_buf).unwrap_or_default()
}

/// `llm-classify` as it was installed together with the running program.
pub(crate) fn bundled(dir: &Path) -> Option<PluginConfig> {
    let file = dir.join(format!("{LLM_CLASSIFY}{}", env::consts::EXE_SUFFIX));
    PluginConfig::new(LLM_CLASSIFY, &file)
        .ok()
        .filter(|_| dir.is_absolute())
}
