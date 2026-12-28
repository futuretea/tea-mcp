use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use url::Url;

pub const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.to_ascii_lowercase().ends_with(".localhost")
    {
        return true;
    }
    trimmed
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn is_disallowed_metadata_hostname(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "metadata" | "metadata.google.internal" | "metadata.azure.internal" | "instance-data"
    )
}

fn is_disallowed_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_link_local() || a == 0 || (a == 169 && b == 254)
}

fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let segs = v6.segments();
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1) {
        return Some(Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32)));
    }
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        return Some(Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32)));
    }
    if segs[0] == 0x2002 {
        return Some(Ipv4Addr::from(((segs[1] as u32) << 16) | (segs[2] as u32)));
    }
    None
}

pub fn is_disallowed_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return !allow_loopback;
            }
            is_disallowed_ipv4(v4)
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return !allow_loopback;
            }
            if v6.is_unspecified() {
                return true;
            }
            let segs = v6.segments();
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // AWS IPv6 IMDS fd00:ec2::254
            if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
                return true;
            }
            // Teredo 2001::/32
            if segs[0] == 0x2001 && segs[1] == 0x0000 {
                return true;
            }
            embedded_ipv4(v6).is_some_and(|v4| is_disallowed_ip(IpAddr::V4(v4), allow_loopback))
        }
    }
}

pub fn validate_remote_url(raw: &str, allow_loopback: bool) -> Result<Url, String> {
    if raw.chars().any(char::is_control) {
        return Err("URL contains disallowed control characters.".to_string());
    }
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("Invalid URL `{raw}`: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("URL `{raw}` must not embed credentials."));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("URL `{raw}` is missing a hostname."))?;
    if is_disallowed_metadata_hostname(host) {
        return Err(format!("Refusing metadata hostname `{host}`."));
    }
    let loopback = is_loopback_host(host);
    if loopback && !allow_loopback {
        return Err(format!(
            "Refusing loopback host `{host}` for remote target."
        ));
    }
    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback && loopback => {}
        other => {
            return Err(format!(
                "Disallowed URL scheme `{other}` for `{host}` (expected https:// or loopback http://)."
            ));
        }
    }
    if let Ok(ip) = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        && is_disallowed_ip(ip, allow_loopback)
    {
        return Err(format!("Refusing disallowed IP address `{ip}`."));
    }
    Ok(parsed)
}

fn strip_known_resource_suffix(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    for marker in [
        "/v0.1/servers",
        "/v0.1",
        "/mcp-connect/",
        "/mcp-connect",
        "/api/",
    ] {
        if let Some(idx) = trimmed.find(marker) {
            return trimmed[..idx].trim_end_matches('/');
        }
    }
    if let Some(prefix) = trimmed.strip_suffix("/api") {
        return prefix.trim_end_matches('/');
    }
    trimmed
}

pub fn derive_app_url(
    config_app_url: Option<&str>,
    resource_url: &str,
    origin: &str,
) -> Result<Url, String> {
    if let Some(explicit) = config_app_url.map(str::trim).filter(|s| !s.is_empty()) {
        let mut parsed = validate_remote_url(explicit, true)?;
        let cleaned = strip_known_resource_suffix(parsed.path()).to_string();
        parsed.set_path(&cleaned);
        parsed.set_query(None);
        parsed.set_fragment(None);
        return Ok(parsed);
    }

    let source = if !resource_url.trim().is_empty() {
        resource_url
    } else {
        origin
    };
    let mut parsed = validate_remote_url(source, true)?;
    let cleaned = strip_known_resource_suffix(parsed.path()).to_string();
    parsed.set_path(&cleaned);
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(parsed)
}

struct SafeDnsResolver {
    allow_loopback: bool,
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            if is_disallowed_metadata_hostname(&host) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("blocked metadata hostname `{host}`"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let mut filtered: Vec<SocketAddr> = Vec::new();
            for addr in addrs {
                if is_disallowed_ip(addr.ip(), allow_loopback) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("blocked disallowed IP `{}` for `{host}`", addr.ip()),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                filtered.push(addr);
            }
            if filtered.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for `{host}`"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(filtered.into_iter());
            Ok(iter)
        })
    }
}

pub fn build_http_client(
    app_url: &Url,
    timeout: Duration,
    insecure: bool,
) -> Result<reqwest::Client, String> {
    let base_origin = app_url.origin().ascii_serialization();
    let allow_loopback = app_url.host_str().is_some_and(is_loopback_host);
    let policy = Policy::custom(move |attempt| {
        if attempt.previous().len() >= 3 {
            return attempt.error("too many redirects");
        }
        if attempt.url().origin().ascii_serialization() != base_origin {
            return attempt.error("refusing cross-origin redirect");
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(policy)
        .dns_resolver(Arc::new(SafeDnsResolver { allow_loopback }));
    if insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))
}

pub async fn read_bounded_bytes(mut resp: reqwest::Response) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length()
        && len as usize > MAX_HTTP_RESPONSE_BYTES
    {
        return Err(format!(
            "HTTP response exceeds maximum size ({MAX_HTTP_RESPONSE_BYTES} bytes)."
        ));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading HTTP response body: {e}"))?
    {
        if out.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
            return Err(format!(
                "HTTP response exceeds maximum size ({MAX_HTTP_RESPONSE_BYTES} bytes)."
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_app_url_from_root_subpath_and_vmcp_urls() {
        assert_eq!(
            derive_app_url(None, "https://obot.example.com/v0.1/servers", "")
                .unwrap()
                .as_str(),
            "https://obot.example.com/"
        );
        assert_eq!(
            derive_app_url(None, "https://corp.example.com/obot/v0.1/servers", "")
                .unwrap()
                .as_str(),
            "https://corp.example.com/obot"
        );
        assert_eq!(
            derive_app_url(
                None,
                "https://corp.example.com/obot/mcp-connect/vmcp1abc",
                ""
            )
            .unwrap()
            .as_str(),
            "https://corp.example.com/obot"
        );
        assert_eq!(
            derive_app_url(
                Some("http://127.0.0.1:8080/api"),
                "https://ignored.example.com/v0.1/servers",
                ""
            )
            .unwrap()
            .as_str(),
            "http://127.0.0.1:8080/"
        );
    }

    #[test]
    fn blocks_unsafe_schemes_imds_and_credentials_in_urls() {
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "http://remote.example.com/oauth",
            "https://user:pass@obot.example.com",
            "https://169.254.169.254/latest",
            "https://metadata.google.internal/computeMetadata",
        ] {
            assert!(
                validate_remote_url(bad, true).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
        assert!(validate_remote_url("http://127.0.0.1:8080/oauth", true).is_ok());
        assert!(validate_remote_url("http://127.0.0.1:8080/oauth", false).is_err());
        assert!(validate_remote_url("https://127.0.0.1:8443/oauth", true).is_ok());
        assert!(validate_remote_url("https://127.0.0.1:8443/oauth", false).is_err());
        assert!(validate_remote_url("https://localhost/oauth", false).is_err());
        assert!(validate_remote_url("https://obot.example.com/\tfoo", false).is_err());
        for mapped_loopback in [
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "64:ff9b::127.0.0.1",
            "2002:7f00:0001::",
        ] {
            let ip: IpAddr = mapped_loopback.parse().unwrap();
            assert!(
                is_disallowed_ip(ip, false),
                "expected embedded IPv6 loopback `{mapped_loopback}` blocked when !allow_loopback"
            );
            assert!(
                !is_disallowed_ip(ip, true),
                "expected embedded IPv6 loopback `{mapped_loopback}` allowed when allow_loopback"
            );
        }
    }
}
