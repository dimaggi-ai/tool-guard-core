//! SSRF-hardened image fetcher for multimodal `llm_classify`

use std::env;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use ureq::config::Config;
use ureq::unversioned::resolver::{ArrayVec, DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use ureq::{Agent, Error as UreqError, Proxy};
use url::Url;

const MAX_IMAGE_BYTES: usize = 8 << 20;

/// Checks whether `ip` is a public unicast address safe to dial.
/// Rejects loopback, link-local, RFC1918, CGNAT 100.64/10, 0/8, 192.0.0/24,
/// 192.0.2/24, multicast, broadcast, unspecified, IPv6 ULA fc00::/7,
/// IPv6 link-local fe80::/10, and IPv4-mapped IPv6 addresses to private IPv4s.
pub fn is_public_unicast(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_private()
                && !matches!(
                    v4.octets(),
                    [0, ..] | [100, 64..=127, ..] | [192, 0, 0 | 2, _]
                )
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unspecified()
                && !v6.is_unicast_link_local()
                && !v6.is_unique_local()
        }
    }
}

/// Validates image URL syntax before any DNS lookup or dial.
pub fn validate_image_fetch_url(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("empty URL".to_string());
    }
    let u = Url::parse(raw).map_err(|e| format!("parse: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!(
            "scheme {:?} not allowed (need http or https)",
            u.scheme()
        ));
    }
    if u.cannot_be_a_base() {
        return Err("opaque URL not allowed".to_string());
    }
    let host = u.host_str().filter(|s| !s.is_empty()).ok_or("no host")?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(format!("userinfo not allowed (host={host:?})"));
    }
    Ok(())
}

/// Custom `ureq` resolver that validates EVERY resolved IP address against
/// `is_public_unicast` and returns only the first verified IP literal so
/// DNS rebinding between lookup and connect is impossible.
#[derive(Debug, Default)]
struct SafePublicResolver;

impl Resolver for SafePublicResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, UreqError> {
        let addrs = DefaultResolver::default().resolve(uri, config, timeout)?;
        if addrs.is_empty() {
            return Err(UreqError::HostNotFound);
        }
        for sa in addrs.iter() {
            if !is_public_unicast(sa.ip()) {
                return Err(UreqError::Other(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("ssrf: refusing to dial non-public address {}", sa.ip()),
                ))));
            }
        }
        let mut pinned: ResolvedSocketAddrs =
            ArrayVec::from_fn(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        pinned.push(addrs[0]);
        Ok(pinned)
    }
}

pub fn is_loopback_host(h: &str) -> bool {
    let s = h.trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost")
        || s.parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn env_any(upper: &str, lower: &str) -> Option<String> {
    [upper, lower]
        .into_iter()
        .find_map(|k| env::var(k).ok().filter(|v| !v.trim().is_empty()))
}

fn cidr_match(host: &str, net: &str, bits: &str) -> bool {
    let (Ok(hip), Ok(mut nip), Ok(mut p)) = (
        host.parse::<IpAddr>(),
        net.parse::<IpAddr>(),
        bits.parse::<u32>(),
    ) else {
        return false;
    };
    if nip.is_ipv6() && nip.to_canonical().is_ipv4() && (96..=128).contains(&p) {
        nip = nip.to_canonical();
        p -= 96;
    }
    match (hip.to_canonical(), nip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if p <= 32 => {
            (u32::from(a) ^ u32::from(b)) & u32::MAX.checked_shl(32 - p).unwrap_or(0) == 0
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if p <= 128 => {
            (u128::from(a) ^ u128::from(b)) & u128::MAX.checked_shl(128 - p).unwrap_or(0) == 0
        }
        _ => false,
    }
}

/// One entry of `NO_PROXY`: `*`, a network, an address or a name, the last two
/// with an optional port. `name` includes its subdomains, `.name` means only them.
pub(crate) fn no_proxy_matches(entry: &str, host: &str, port: Option<u16>) -> bool {
    let entry = entry.trim().to_ascii_lowercase();
    if entry == "*" {
        return true;
    }
    let bare = |s: &str| s.trim_matches(|c| c == '[' || c == ']').to_owned();
    let host = bare(host);
    if let Some((net, bits)) = entry.split_once('/') {
        return cidr_match(&host, net, bits);
    }
    let (name, wanted) = match entry.rsplit_once(':') {
        Some((name, wanted)) if !name.contains(':') || name.ends_with(']') => (name, wanted),
        _ => (entry.as_str(), ""),
    };
    if !wanted.is_empty() && port.map(|p| p.to_string()).as_deref() != Some(wanted) {
        return false;
    }
    let name = bare(name);
    match (name.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => return a.to_canonical() == b.to_canonical(),
        (Err(_), Err(_)) if !name.is_empty() => {}
        _ => return false,
    }
    let name = if name.starts_with("*.") {
        &name[1..]
    } else {
        name.as_str()
    };
    host.strip_suffix(name)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.') || name.starts_with('.'))
}

/// Resolves `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` matching Go's `ProxyFromEnvironment`.
/// Never uses a proxy for loopback hosts.
pub fn env_proxy_for_url(raw_url: &str) -> Option<Proxy> {
    let u = Url::parse(raw_url).ok()?;
    let host = u.host_str()?;
    if is_loopback_host(host) {
        return None;
    }
    let host_lc = host.to_ascii_lowercase();
    let port = u.port_or_known_default();
    if env_any("NO_PROXY", "no_proxy")
        .is_some_and(|v| v.split(',').any(|e| no_proxy_matches(e, &host_lc, port)))
    {
        return None;
    }
    let raw = match u.scheme() {
        "https" => env_any("HTTPS_PROXY", "https_proxy"),
        "http" => env_any("HTTP_PROXY", "http_proxy"),
        _ => None,
    }?;
    Proxy::new(raw.trim()).ok()
}

pub fn build_safe_fetch_agent(timeout: Duration, url: &str) -> Result<Agent, String> {
    let fetch_timeout = timeout.min(Duration::from_secs(15));
    let cfg = Config::builder()
        .http_status_as_error(false)
        .proxy(None)
        .tls_config(crate::tls::config(url)?)
        .max_redirects(0)
        .timeout_global(Some(fetch_timeout))
        .timeout_connect(Some(Duration::from_secs(5).min(fetch_timeout)))
        .timeout_recv_response(Some(Duration::from_secs(10).min(fetch_timeout)))
        .build();
    Ok(Agent::with_parts(
        cfg,
        DefaultConnector::default(),
        SafePublicResolver,
    ))
}

/// Fetches an image URL using an SSRF-hardened agent and returns standard base64.
/// Errors are intentionally non-specific to prevent internal port-scan side channels.
pub fn fetch_image_base64(agent: &Agent, raw_url: &str) -> Result<String, String> {
    validate_image_fetch_url(raw_url).map_err(|e| format!("image URL rejected: {e}"))?;
    let resp = agent
        .get(raw_url)
        .call()
        .map_err(|_| "image fetch failed".to_string())?;
    if resp.status().as_u16() != 200 {
        return Err("image fetch non-200".to_string());
    }
    let mut buf = Vec::new();
    let mut reader = resp
        .into_body()
        .into_reader()
        .take((MAX_IMAGE_BYTES + 1) as u64);
    reader
        .read_to_end(&mut buf)
        .map_err(|_| "read image".to_string())?;
    if buf.len() > MAX_IMAGE_BYTES {
        return Err(format!("image exceeds {MAX_IMAGE_BYTES} bytes cap"));
    }
    Ok(crate::base64::encode(&buf))
}
