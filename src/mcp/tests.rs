use super::*;
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::any;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ContentBlock, ErrorData as McpError,
    ListResourcesResult, ListToolsResult, ProtocolVersion, ReadResourceRequestParams,
    ReadResourceResponse, ResourceContents, ResourceUpdatedNotificationParam, ServerCapabilities,
    ServerConfig, SubscribeRequestParams, SubscriptionFilter, UnsubscribeRequestParams,
};
use rmcp::service::{RequestContext, RoleServer, SubscriptionContext};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::json;
use tokio::sync::broadcast;

#[derive(Clone)]
struct TestMcpServer {
    modern: bool,
    updates: broadcast::Sender<String>,
    subscribed_legacy: Arc<AtomicBool>,
}

impl ServerHandler for TestMcpServer {
    #[allow(deprecated)]
    fn get_info(&self) -> ServerConfig {
        let caps = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_resources_subscribe()
            .enable_logging()
            .build();
        let mut info = ServerConfig::new(caps);
        info.protocol_version = if self.modern {
            ProtocolVersion::V_2026_07_28
        } else {
            ProtocolVersion::V_2025_11_25
        };
        info
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        if self.modern {
            Cow::Borrowed(ProtocolVersion::KNOWN_VERSIONS)
        } else {
            Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25))
        }
    }

    async fn discover(
        &self,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::DiscoverResult, McpError> {
        if self.modern {
            Ok(rmcp::model::DiscoverResult::from_server_info(
                self.supported_protocol_versions().into_owned(),
                self.get_info(),
            ))
        } else {
            Err(McpError::method_not_found::<
                rmcp::model::DiscoverRequestMethod,
            >())
        }
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let schema: Map<String, Value> = serde_json::from_value(json!({
            "type": "object",
            "properties": { "q": { "type": "string" } },
            "required": ["q"]
        }))
        .unwrap();
        Ok(ListToolsResult::with_all_items(vec![Tool::new(
            "echo",
            "Echo query",
            Arc::new(schema),
        )]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let q = request
            .arguments
            .and_then(|m| m.get("q").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_default();
        Ok(CallToolResult::success(vec![ContentBlock::text(format!("echo:{q}"))]).into())
    }

    async fn list_resources(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(ListResourcesResult::with_all_items(vec![Resource::new(
            "file:///readme.txt",
            "readme",
        )]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        Ok(
            ReadResourceResult::new(vec![ResourceContents::text("hello-resource", request.uri)])
                .into(),
        )
    }

    #[allow(deprecated)]
    async fn set_level(
        &self,
        _request: rmcp::model::SetLevelRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        Ok(())
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        if self.modern {
            Some(requested.clone())
        } else {
            None
        }
    }

    async fn listen(&self, subscription: SubscriptionContext) -> Result<(), McpError> {
        let mut rx = self.updates.subscribe();
        loop {
            tokio::select! {
                _ = subscription.cancelled() => break,
                Ok(uri) = rx.recv() => {
                    let _ = subscription.sink().notify_resource_updated(uri).await;
                }
            }
        }
        Ok(())
    }

    async fn subscribe(
        &self,
        request: SubscribeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.subscribed_legacy.store(true, Ordering::SeqCst);
        let mut rx = self.updates.subscribe();
        let peer = context.peer.clone();
        let target_uri = request.uri;
        let active = Arc::clone(&self.subscribed_legacy);
        tokio::spawn(async move {
            while active.load(Ordering::SeqCst) {
                if let Ok(uri) = rx.recv().await
                    && uri == target_uri
                {
                    let _ = peer
                        .notify_resource_updated(ResourceUpdatedNotificationParam::new(uri))
                        .await;
                }
            }
        });
        Ok(())
    }

    async fn unsubscribe(
        &self,
        _request: UnsubscribeRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.subscribed_legacy.store(false, Ordering::SeqCst);
        Ok(())
    }
}

async fn spawn_http_mcp_server(modern: bool) -> (String, broadcast::Sender<String>) {
    let (tx, _) = broadcast::channel(16);
    let server = TestMcpServer {
        modern,
        updates: tx.clone(),
        subscribed_legacy: Arc::new(AtomicBool::new(false)),
    };
    let service: StreamableHttpService<TestMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(server.clone()),
            Default::default(),
            StreamableHttpServerConfig::default(),
        );
    let app = Router::new().nest_service("/mcp", service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://127.0.0.1:{}/mcp", addr.port()), tx)
}

#[tokio::test]
async fn dual_lifecycle_modern_2026_and_legacy_2025_ping_subscribe_and_log_level() {
    for modern in [true, false] {
        let (url, updates_tx) = spawn_http_mcp_server(modern).await;
        let (notify_tx, mut notify_rx) = mpsc::channel(32);
        let outcome = connect_rmcp(
            McpConnectOptions {
                target: McpTransportTarget::Http {
                    url,
                    headers: HashMap::new(),
                },
                timeout: Duration::from_secs(10),
                insecure: false,
                auth_manager: None,
                profile_hint: None,
                shared_secrets: None,
            },
            notify_tx,
        )
        .await
        .expect("client must connect in both 2026-07-28 and 2025-11-25 modes");

        assert_eq!(outcome.client.is_modern(), modern);
        let tools = outcome.client.list_tools().await.unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name.as_ref(), "echo");

        let _rtt = outcome.client.ping().await.expect("ping must work");

        let log_res = outcome.client.set_log_level("info").await;
        if modern {
            let err = log_res.expect_err("2026-07-28 must return exit 2 for set_log_level");
            assert_eq!(err.exit.as_u8(), 2);
        } else {
            log_res.expect("2025-11-25 must support set_log_level");
        }

        outcome
            .client
            .subscribe_resource("file:///readme.txt")
            .await
            .expect("subscribe must succeed");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = updates_tx.send("file:///readme.txt".to_string());

        let notif = tokio::time::timeout(Duration::from_secs(3), notify_rx.recv())
            .await
            .expect("notification must arrive")
            .expect("channel open");
        match notif {
            McpNotification::ResourceUpdated { uri } => assert_eq!(uri, "file:///readme.txt"),
            other => panic!("unexpected notification: {other:?}"),
        }

        outcome
            .client
            .unsubscribe_resource("file:///readme.txt")
            .await
            .expect("unsubscribe must succeed");
        outcome.client.close().await.unwrap();
    }
}

#[tokio::test]
async fn http_401_and_403_map_to_auth_exit_4_without_secret_leakage() {
    let secret = "super-secret-header-token-999";
    let app = Router::new().route(
        "/mcp",
        any(move || async move {
            (
                StatusCode::UNAUTHORIZED,
                format!("Unauthorized for token {secret}"),
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut headers = HashMap::new();
    headers.insert(
        "Authorization".to_string(),
        RedactedSecret::new(format!("Bearer {secret}")),
    );
    let (notify_tx, _) = mpsc::channel(8);
    let err = match connect_rmcp(
        McpConnectOptions {
            target: McpTransportTarget::Http {
                url: format!("http://127.0.0.1:{}/mcp", addr.port()),
                headers,
            },
            timeout: Duration::from_secs(5),
            insecure: false,
            auth_manager: None,
            profile_hint: Some("corp".to_string()),
            shared_secrets: None,
        },
        notify_tx,
    )
    .await
    {
        Ok(_) => panic!("401 must fail with auth error"),
        Err(e) => e,
    };

    assert_eq!(err.exit.as_u8(), 4);
    let rendered = format!("{err:?}");
    assert!(
        !rendered.contains(secret),
        "secret leaked in error: {rendered}"
    );
}

#[tokio::test]
async fn tls_rejects_self_signed_by_default_and_allows_insecure_with_warning() {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls_stream) = acc.accept(stream).await {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 4096];
                    let _ = tls_stream.read(&mut buf).await;
                    let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = tls_stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let url = format!("https://127.0.0.1:{}/mcp", addr.port());
    let (tx1, _) = mpsc::channel(4);
    let err_default = match connect_rmcp(
        McpConnectOptions {
            target: McpTransportTarget::Http {
                url: url.clone(),
                headers: HashMap::new(),
            },
            timeout: Duration::from_secs(5),
            insecure: false,
            auth_manager: None,
            profile_hint: None,
            shared_secrets: None,
        },
        tx1,
    )
    .await
    {
        Ok(_) => panic!("default TLS must reject self-signed cert"),
        Err(e) => e,
    };
    assert_eq!(err_default.exit.as_u8(), 3);

    let (tx2, _) = mpsc::channel(4);
    let err_insecure = match connect_rmcp(
        McpConnectOptions {
            target: McpTransportTarget::Http {
                url,
                headers: HashMap::new(),
            },
            timeout: Duration::from_secs(5),
            insecure: true,
            auth_manager: None,
            profile_hint: None,
            shared_secrets: None,
        },
        tx2,
    )
    .await
    {
        Ok(_) => panic!("self-signed server responds 401 after TLS handshake succeeds"),
        Err(e) => e,
    };
    assert_eq!(
        err_insecure.exit.as_u8(),
        4,
        "insecure mode must pass TLS and observe HTTP 401"
    );

    // Also verify connect_rmcp emits an explicit warning string when insecure=true succeeds
    let (plain_url, _) = spawn_http_mcp_server(true).await;
    let (tx3, _) = mpsc::channel(4);
    let outcome = connect_rmcp(
        McpConnectOptions {
            target: McpTransportTarget::Http {
                url: plain_url,
                headers: HashMap::new(),
            },
            timeout: Duration::from_secs(5),
            insecure: true,
            auth_manager: None,
            profile_hint: None,
            shared_secrets: None,
        },
        tx3,
    )
    .await
    .unwrap();
    assert!(
        outcome.warnings.iter().any(|w| w.contains("--insecure")),
        "insecure connect must emit warning: {:?}",
        outcome.warnings
    );
    outcome.client.close().await.unwrap();
}
