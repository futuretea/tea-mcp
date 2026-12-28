use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::{self, Attempt};
use url::Url;

use crate::error::AppError;

pub const MAX_REDIRECTS: usize = 3;

const CLOUD_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
];

/// Custom DNS resolver installed on the registry HTTP client so every TCP connect
/// and same-origin redirect is validated at resolution time (no DNS-rebinding TOCTOU).
#[derive(Debug, Default)]
pub struct RegistryDnsResolver;

impl Resolve for RegistryDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            if is_disallowed_metadata_hostname(&host) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("disallowed cloud metadata host `{host}`"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if resolved.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution for `{host}` returned no addresses"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let mut allowed = Vec::with_capacity(resolved.len());
            for addr in resolved {
                if is_disallowed_ip(addr.ip(), true) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "host `{host}` resolved to disallowed link-local/IMDS/reserved address `{}`",
                            addr.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                allowed.push(addr);
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

pub fn same_origin_redirect_policy() -> redirect::Policy {
    redirect::Policy::custom(|attempt: Attempt| {
        // `attempt.previous()` includes the initial URL, so `len == 1` on hop 1.
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let Some(prev) = attempt.previous().last() else {
            return attempt.stop();
        };
        let next = attempt.url();
        if prev.origin() != next.origin() {
            return attempt.error("refusing cross-origin redirect on registry request");
        }
        attempt.follow()
    })
}

pub fn is_disallowed_metadata_hostname(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    CLOUD_METADATA_HOSTS.contains(&clean.as_str())
}

pub fn is_loopback_host_str(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if clean.eq_ignore_ascii_case("localhost") || clean.to_ascii_lowercase().ends_with(".localhost")
    {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || extract_embedded_ipv4(v6).is_some_and(|v4| v4.is_loopback())
        }
    })
}

fn is_disallowed_ipv4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    let octets = v4.octets();
    let is_this_network = octets[0] == 0; // 0.0.0.0/8
    let loopback_blocked = !allow_loopback && v4.is_loopback();
    is_this_network
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || loopback_blocked
}

fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return Some(mapped);
    }
    let segs = v6.segments();
    // IPv4-compatible IPv6 `::a.b.c.d` (excluding `::` and `::1`).
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1) {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // NAT64 well-known prefix `64:ff9b::/96` (RFC 6052).
    if segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // 6to4 `2002::/16` embeds IPv4 in segments 1..=2.
    if segs[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        ));
    }
    None
}

fn is_disallowed_ipv6(v6: Ipv6Addr, allow_loopback: bool) -> bool {
    let segs = v6.segments();
    // AWS IPv6 IMDS (`fd00:ec2::254`, inside ULA `fc00::/7`).
    let is_aws_imds = v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
    // Local-use NAT64 `64:ff9b:1::/48` (RFC 8215) can embed IPv4 at arbitrary offsets; block unconditionally.
    let is_local_nat64 = segs[..3] == [0x0064, 0xff9b, 0x0001];
    // Teredo `2001:0000::/32` embeds obfuscated IPv4 targets; block unconditionally.
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let loopback_blocked = !allow_loopback && v6.is_loopback();
    if is_aws_imds
        || is_local_nat64
        || is_teredo
        || is_link_local
        || v6.is_unspecified()
        || v6.is_multicast()
        || loopback_blocked
    {
        return true;
    }
    if let Some(v4) = extract_embedded_ipv4(v6) {
        return is_disallowed_ipv4(v4, allow_loopback);
    }
    false
}

pub fn is_disallowed_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6, allow_loopback),
    }
}

/// Synchronous host/literal-IP guard invoked before sending any registry HTTP request.
/// DNS-resolved hostnames are additionally enforced at connect time by `RegistryDnsResolver`.
pub fn validate_registry_url_host(url: &Url) -> Result<(), AppError> {
    let Some(host) = url.host_str() else {
        return Err(AppError::usage("Registry URL must include a host.", None));
    };
    if is_disallowed_metadata_hostname(host) {
        return Err(AppError::auth(
            format!("Refusing registry request to disallowed cloud metadata host `{host}`."),
            Some("Verify the registry URL does not target cloud metadata endpoints.".into()),
        ));
    }
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>()
        && is_disallowed_ip(ip, true)
    {
        return Err(AppError::auth(
            format!(
                "Refusing registry request to disallowed link-local/IMDS/reserved address `{ip}`."
            ),
            Some(
                "Verify the registry URL does not target link-local or cloud metadata endpoints."
                    .into(),
            ),
        ));
    }
    Ok(())
}

/// Synchronous host/literal-IP check for a registry-advertised remote URL.
/// Returns `Ok(None)` when the host is an already-validated IP literal, or
/// `Ok(Some((host, port, registry_is_loopback)))` when DNS resolution is still needed.
pub fn validate_discovered_remote_url_static(
    registry_base_url: &str,
    remote_url: &str,
) -> Result<Option<(String, u16, bool)>, AppError> {
    let reg_url = Url::parse(registry_base_url)
        .map_err(|e| AppError::usage(format!("Invalid registry URL: {e}"), None))?;
    let target_url = Url::parse(remote_url)
        .map_err(|e| AppError::server(format!("Invalid remote URL `{remote_url}`: {e}"), None))?;

    let registry_is_loopback = reg_url.host_str().is_some_and(is_loopback_host_str);
    let Some(target_host) = target_url.host_str() else {
        return Err(AppError::server(
            "Registry returned remote URL without host.",
            None,
        ));
    };

    if is_disallowed_metadata_hostname(target_host) {
        return Err(AppError::auth(
            format!(
                "Refusing registry-advertised remote URL targeting cloud metadata host `{target_host}`."
            ),
            None,
        ));
    }
    if !registry_is_loopback && is_loopback_host_str(target_host) {
        return Err(AppError::auth(
            format!("Refusing non-loopback registry's redirect/remote target on loopback host `{target_host}`."),
            Some("Connect directly to local servers by explicit URL rather than through a remote registry.".into()),
        ));
    }

    let clean = target_host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        if is_disallowed_ip(ip, registry_is_loopback) {
            return Err(AppError::auth(
                format!(
                    "Refusing registry-advertised remote URL targeting disallowed address `{ip}`."
                ),
                None,
            ));
        }
        return Ok(None);
    }

    let port = target_url.port_or_known_default().unwrap_or(443);
    Ok(Some((clean.to_string(), port, registry_is_loopback)))
}

/// Validate a remote MCP URL returned by a registry before establishing a session connection.
/// Always blocks link-local/IMDS/reserved addresses, and blocks loopback targets when the
/// registry source itself is non-loopback (preventing untrusted registries from pivoting to
/// localhost services such as an unauthenticated local `--proxy`).
pub async fn validate_discovered_remote_url(
    registry_base_url: &str,
    remote_url: &str,
) -> Result<(), AppError> {
    let Some((clean, port, registry_is_loopback)) =
        validate_discovered_remote_url_static(registry_base_url, remote_url)?
    else {
        return Ok(());
    };

    let addrs = tokio::net::lookup_host((clean.as_str(), port))
        .await
        .map_err(|e| {
            AppError::network(
                "dns",
                format!("Failed to resolve registry-advertised remote host `{clean}`: {e}"),
                false,
                None,
            )
        })?;
    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        if is_disallowed_ip(addr.ip(), registry_is_loopback) {
            return Err(AppError::auth(
                format!(
                    "Refusing registry-advertised remote host `{clean}` resolving to disallowed address `{}`.",
                    addr.ip()
                ),
                None,
            ));
        }
    }
    if !saw_any {
        return Err(AppError::network(
            "dns",
            format!("DNS resolution for remote host `{clean}` returned no addresses."),
            false,
            None,
        ));
    }
    Ok(())
}

pub fn build_registry_http_client(
    timeout: std::time::Duration,
    insecure: bool,
) -> Result<reqwest::Client, AppError> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(same_origin_redirect_policy())
        .dns_resolver(Arc::new(RegistryDnsResolver));
    if insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder.build().map_err(|e| {
        AppError::network(
            "http_client_init",
            format!("Failed to build registry HTTP client: {e}"),
            false,
            None,
        )
    })
}
