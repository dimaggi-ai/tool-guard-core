use std::fmt;

#[derive(Debug, Clone)]
pub struct Error {
    message: String,
    key: String,
    /// A policy that 0.8.1 could enforce cannot be evaluated here.
    /// The legacy hook must deny even without an explicit fail-closed option.
    pub only_new: bool,
}

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            only_new: false,
            key: String::new(),
        }
    }

    pub fn only_new(msg: impl Into<String>) -> Self {
        Self {
            only_new: true,
            ..Self::new(msg)
        }
    }

    // The innermost decoder knows the precise YAML key.
    pub(crate) fn key(mut self, key: impl Into<String>) -> Self {
        if self.key.is_empty() {
            self.key = key.into()
        }
        self
    }

    pub(crate) fn locate(
        self,
        path: &str,
        lines: &std::collections::HashMap<String, usize>,
    ) -> Self {
        let mut key = self.key.as_str();
        loop {
            if let Some(line) = lines.get(key) {
                return self.at(format!("{path}:{line}"));
            }
            let Some((parent, _)) = key.rsplit_once(['.', '[']) else {
                return self.at(path);
            };
            key = parent;
        }
    }

    /// The same error with the place in front of it.
    pub fn at(self, place: impl fmt::Display) -> Self {
        Self {
            message: format!("{place}: {}", self.message),
            ..self
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::new(e.to_string())
    }
}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

impl From<&str> for Error {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}
