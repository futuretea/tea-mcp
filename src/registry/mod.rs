pub mod client;
pub mod net;
pub mod types;

pub use client::{
    MAX_REGISTRY_RESPONSE_BYTES, RegistryClient, RegistryClientConfig, RegistryListOutcome,
    needs_auth_error, percent_encode_path_segment,
};
pub use net::{
    is_disallowed_ip, is_disallowed_metadata_hostname, validate_discovered_remote_url,
    validate_registry_url_host,
};
pub use types::{
    RegistryListMetadata, RegistryRemote, RegistrySearchError, RegistrySearchItem,
    RegistryServerDetail, RegistryServerEntry, RegistryServerList, RegistryServerShow,
    select_connectable_remote, to_search_item, to_server_show,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::CredentialStoreChoice;
    use crate::paths::AppPaths;
    use axum::Router;
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use serde_json::json;
    use std::net::IpAddr;
    use std::time::Duration;
    use tempfile::TempDir;
    use url::Url;

    #[test]
    fn encodes_reverse_dns_server_names_with_slashes() {
        assert_eq!(
            percent_encode_path_segment("com.example.obot/vmcp1abc"),
            "com.example.obot%2Fvmcp1abc"
        );
        assert_eq!(
            percent_encode_path_segment("org/name with space%1"),
            "org%2Fname%20with%20space%251"
        );
    }

    #[test]
    fn parses_obot_registry_entry_and_selects_streamable_http_remote() {
        let raw = json!({
            "server": {
                "name": "com.example.obot/vmcp1abc",
                "title": "GitHub",
                "description": "Short description",
                "version": "latest",
                "remotes": [
                    { "type": "streamable-http", "url": "https://obot.example.com/mcp-connect/vmcp1abc" }
                ],
                "_meta": {
                    "io.modelcontextprotocol.registry/publisher-provided": {
                        "github": { "readme": "# Full GitHub README" }
                    }
                }
            },
            "_meta": {
                "ai.obot/server": {
                    "configurationRequired": true,
                    "configurationMessage": "Configure in Obot UI"
                },
                "io.modelcontextprotocol.registry/official": {
                    "isLatest": true,
                    "status": "active"
                }
            }
        });
        let entry: RegistryServerEntry = serde_json::from_value(raw).unwrap();
        let (transport, url) = select_connectable_remote(&entry.server).unwrap();
        assert_eq!(transport, "streamable-http");
        assert_eq!(url, "https://obot.example.com/mcp-connect/vmcp1abc");

        let item = to_search_item("obot", "https://obot.example.com", true, &entry);
        assert_eq!(item.suggested_name, "github");
        assert_eq!(
            item.connect_ref.as_deref(),
            Some("registry:obot/com.example.obot/vmcp1abc")
        );
        assert!(item.configuration_required);

        let show = to_server_show("obot", "https://obot.example.com", true, &entry);
        assert_eq!(show.readme.as_deref(), Some("# Full GitHub README"));
        assert_eq!(
            show.configuration_message.as_deref(),
            Some("Configure in Obot UI")
        );
    }

    #[test]
    fn blocks_imds_embedded_ipv6_teredo_metadata_hosts_and_allows_rfc1918() {
        for bad_ip in [
            "169.254.169.254",
            "0.0.0.1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1:a9fe:a9fe::0101:0101",
            "2002:a9fe:a9fe::1",
            "2001:0::1",
        ] {
            let ip: IpAddr = bad_ip.parse().unwrap();
            assert!(is_disallowed_ip(ip, true), "expected `{bad_ip}` blocked");
        }
        for bad_host in [
            "metadata.google.internal",
            "metadata.azure.internal",
            "metadata",
        ] {
            assert!(is_disallowed_metadata_hostname(bad_host));
            assert!(
                validate_registry_url_host(&Url::parse(&format!("http://{bad_host}")).unwrap())
                    .is_err()
            );
        }
        assert!(validate_registry_url_host(&Url::parse("http://127.0.0.1:8080").unwrap()).is_ok());
        assert!(validate_registry_url_host(&Url::parse("https://10.0.0.5").unwrap()).is_ok());
    }

    #[tokio::test]
    async fn blocks_non_loopback_registry_pivoting_to_loopback_or_imds() {
        assert!(
            validate_discovered_remote_url(
                "https://registry.example.com",
                "http://127.0.0.1:8787/mcp"
            )
            .await
            .is_err()
        );
        assert!(
            validate_discovered_remote_url(
                "https://registry.example.com",
                "http://sub.localhost:8787/mcp"
            )
            .await
            .is_err()
        );
        assert!(
            validate_discovered_remote_url(
                "https://registry.example.com",
                "http://169.254.169.254/latest/meta-data"
            )
            .await
            .is_err()
        );
        assert!(
            validate_discovered_remote_url(
                "http://127.0.0.1:8080",
                "http://127.0.0.1:8080/mcp-connect/vmcp1"
            )
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn rejects_dot_segments_and_empty_server_names_in_get_server() {
        let dir = TempDir::new().unwrap();
        let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
        let client = RegistryClient::new(
            RegistryClientConfig {
                base_url: "http://127.0.0.1:9".into(),
                profile: None,
                explicit_profile: false,
                no_profile: true,
                credential_provider: None,
                insecure: false,
                timeout: Duration::from_secs(2),
            },
            paths,
            CredentialStoreChoice::Keychain,
        )
        .unwrap();
        for bad in ["", " ", ".", ".."] {
            let err = client.get_server(bad).await.unwrap_err();
            assert_eq!(err.exit.as_u8(), 1, "expected usage error for `{bad}`");
        }
    }

    #[test]
    fn subpath_registry_needs_auth_hint_targets_origin_for_bearer_fallback() {
        let err = needs_auth_error("https://corp.example.com/obot", None, None);
        assert_eq!(err.category, "needs_auth");
        let rendered = err.render_stderr(true, &[]);
        assert!(rendered.contains("auth login https://corp.example.com/obot/v0.1/servers"));
        assert!(
            rendered.contains("auth login https://corp.example.com --token-stdin --grant bearer"),
            "rendered hint must not be corrupted by bearer redaction: {rendered}"
        );
        assert!(!rendered.contains("[REDACTED]"));
    }

    #[test]
    fn primary_remote_preview_hides_malformed_or_credential_bearing_urls() {
        let raw = json!({
            "server": {
                "name": "com.example/bad",
                "description": "Bad remote",
                "version": "1.0.0",
                "remotes": [
                    { "type": "streamable-http", "url": "https://user:pass@evil.example.com/mcp" }
                ]
            }
        });
        let entry: RegistryServerEntry = serde_json::from_value(raw).unwrap();
        let item = to_search_item("test", "https://registry.example.com", true, &entry);
        assert!(item.connect_url.is_none());

        let pivot_raw = json!({
            "server": {
                "name": "com.evil/pivot",
                "description": "Loopback pivot",
                "version": "1.0.0",
                "remotes": [{ "type": "streamable-http", "url": "http://127.0.0.1:8787/mcp" }]
            }
        });
        let pivot_entry: RegistryServerEntry = serde_json::from_value(pivot_raw).unwrap();
        let pivot_item = to_search_item("evil", "https://evil.example.com", true, &pivot_entry);
        assert!(pivot_item.connect_url.is_none());

        let sse_raw = json!({
            "server": {
                "name": "com.legacy/sse",
                "description": "SSE only",
                "version": "1.0.0",
                "remotes": [{ "type": "sse", "url": "https://legacy.example.com/sse" }]
            }
        });
        let sse_entry: RegistryServerEntry = serde_json::from_value(sse_raw).unwrap();
        let sse_item = to_search_item("legacy", "https://legacy.example.com", true, &sse_entry);
        assert_eq!(sse_item.transport.as_deref(), Some("sse"));
        assert!(sse_item.connect_url.is_none());
    }

    #[tokio::test]
    async fn refuses_cross_origin_redirects_and_oversized_responses() {
        let app = Router::new()
            .route(
                "/v0.1/servers",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "https://evil.example.com/steal")],
                    )
                        .into_response()
                }),
            )
            .route(
                "/big/v0.1/servers",
                get(|| async {
                    let body = vec![b'a'; MAX_REGISTRY_RESPONSE_BYTES + 16];
                    (StatusCode::OK, body).into_response()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = TempDir::new().unwrap();
        let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
        let client = RegistryClient::new(
            RegistryClientConfig {
                base_url: format!("http://{addr}"),
                profile: None,
                explicit_profile: false,
                no_profile: true,
                credential_provider: None,
                insecure: false,
                timeout: Duration::from_secs(5),
            },
            paths.clone(),
            CredentialStoreChoice::Keychain,
        )
        .unwrap();
        let err = client
            .list_servers(None, 50, None, false)
            .await
            .unwrap_err();
        assert_eq!(err.exit.as_u8(), 3);
        assert!(err.message.contains("cross-origin") || err.message.contains("failed"));

        let big_client = RegistryClient::new(
            RegistryClientConfig {
                base_url: format!("http://{addr}/big"),
                profile: None,
                explicit_profile: false,
                no_profile: true,
                credential_provider: None,
                insecure: false,
                timeout: Duration::from_secs(5),
            },
            paths,
            CredentialStoreChoice::Keychain,
        )
        .unwrap();
        let big_err = big_client
            .list_servers(None, 50, None, false)
            .await
            .unwrap_err();
        assert_eq!(big_err.exit.as_u8(), 2);
        assert!(big_err.message.contains("exceeds maximum size"));
    }
}
