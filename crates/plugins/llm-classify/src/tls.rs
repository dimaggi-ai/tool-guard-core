//! The certificate authorities that an HTTPS connection trusts.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::{env, fs};

use ureq::tls::{parse_pem, Certificate, PemItem, RootCerts, TlsConfig};

/// Linux keeps its list in one of these files. Elsewhere the built-in list counts.
const FILES: &[&str] = if cfg!(target_os = "linux") {
    &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ]
} else {
    &[]
};
const FOLDERS: &[&str] = if cfg!(target_os = "linux") {
    &["/etc/ssl/certs", "/etc/pki/tls/certs"]
} else {
    &[]
};

/// `SSL_CERT_FILE` and `SSL_CERT_DIR` replace the places of the system, as in 0.8.1 on Linux.
pub fn config(url: &str) -> Result<TlsConfig, String> {
    let default = TlsConfig::builder();
    if !url
        .get(..6)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https:"))
    {
        return Ok(default.build());
    }
    let named = |key| env::var_os(key).filter(|value| !value.is_empty());
    let (file, folders) = (named("SSL_CERT_FILE"), named("SSL_CERT_DIR"));
    let mut roots = Vec::new();
    match &file {
        Some(file) => {
            read(Path::new(file), &mut roots);
        }
        None => {
            FILES.iter().any(|file| read(Path::new(file), &mut roots));
        }
    }
    let list = |value: &OsString| env::split_paths(value).collect();
    let folders = folders.as_ref().map_or_else(
        || FOLDERS.iter().map(PathBuf::from).collect::<Vec<_>>(),
        list,
    );
    for entry in folders
        .iter()
        .filter_map(|folder| fs::read_dir(folder).ok())
        .flatten()
        .flatten()
    {
        read(&entry.path(), &mut roots);
    }
    if roots.is_empty() {
        return match named("SSL_CERT_FILE").or(named("SSL_CERT_DIR")) {
            Some(place) => Err(format!("no certificate in {}", place.to_string_lossy())),
            None => Ok(default.build()),
        };
    }
    Ok(default.root_certs(RootCerts::from(roots)).build())
}

fn read(path: &Path, roots: &mut Vec<Certificate<'static>>) -> bool {
    let Ok(pem) = fs::read(path) else {
        return false;
    };
    roots.extend(parse_pem(&pem).filter_map(|item| match item {
        Ok(PemItem::Certificate(root)) => Some(root),
        _ => None,
    }));
    true
}
