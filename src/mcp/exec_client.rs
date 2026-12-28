use std::collections::HashMap;
use std::sync::{Arc, RwLock as StdRwLock};

use futures::stream::BoxStream;
use http::header::{HeaderName, HeaderValue};
use rmcp::model::ClientJsonRpcMessage;
use rmcp::transport::auth::AuthError;
use rmcp::transport::streamable_http_client::{
    SseError, StreamableHttpClient, StreamableHttpError, StreamableHttpPostResponse,
    StreamableHttpResponseLimits,
};
use sse_stream::Sse;

use crate::auth::ExecCredentialRuntime;
use crate::mcp::register_secret_in_sink;

/// Dynamic Streamable HTTP client wrapper backed by an external Exec Credential Provider.
///
/// Resolves fresh headers (using in-memory / encrypted Vault cache with proactive expiry
/// refresh) before every outbound HTTP request, registers secrets into the shared redaction
/// sink, and invalidates cached credentials on HTTP 401 without replaying non-idempotent calls.
#[derive(Clone)]
pub struct ExecAuthHttpClient {
    inner: reqwest::Client,
    runtime: Arc<ExecCredentialRuntime>,
    known_secrets: Arc<StdRwLock<Vec<String>>>,
}

impl ExecAuthHttpClient {
    pub fn new(
        inner: reqwest::Client,
        runtime: Arc<ExecCredentialRuntime>,
        known_secrets: Arc<StdRwLock<Vec<String>>>,
    ) -> Self {
        Self {
            inner,
            runtime,
            known_secrets,
        }
    }

    async fn apply_exec_headers(
        &self,
        auth_header: &Option<String>,
        custom_headers: &mut HashMap<HeaderName, HeaderValue>,
    ) -> Result<(), StreamableHttpError<reqwest::Error>> {
        let resolved = self.runtime.resolve_headers().await.map_err(|err| {
            StreamableHttpError::Auth(AuthError::AuthorizationFailed(err.message))
        })?;

        let caller_has_auth = auth_header.is_some()
            || custom_headers
                .keys()
                .any(|k| k.as_str().eq_ignore_ascii_case("authorization"));

        for (k, v) in resolved {
            if caller_has_auth && k.eq_ignore_ascii_case("authorization") {
                continue;
            }
            register_secret_in_sink(&self.known_secrets, v.expose());
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                StreamableHttpError::Auth(AuthError::AuthorizationFailed(format!(
                    "Invalid exec credential header name `{k}`: {e}"
                )))
            })?;
            let value = HeaderValue::from_str(v.expose()).map_err(|e| {
                StreamableHttpError::Auth(AuthError::AuthorizationFailed(format!(
                    "Invalid exec credential header value for `{k}`: {e}"
                )))
            })?;
            custom_headers.insert(name, value);
        }
        Ok(())
    }

    async fn handle_result<T>(
        &self,
        res: Result<T, StreamableHttpError<reqwest::Error>>,
    ) -> Result<T, StreamableHttpError<reqwest::Error>> {
        let is_unauthorized = match &res {
            Err(StreamableHttpError::AuthRequired(_)) => true,
            Err(StreamableHttpError::Client(err)) => {
                err.status() == Some(reqwest::StatusCode::UNAUTHORIZED)
            }
            _ => false,
        };
        if is_unauthorized {
            // Invalidate cached credentials so the next ensure/request refreshes or triggers login.
            // Never replay here: `post_message` may carry a non-idempotent `tools/call`.
            self.runtime.invalidate().await;
        }
        res
    }
}

impl StreamableHttpClient for ExecAuthHttpClient {
    type Error = reqwest::Error;

    async fn post_message(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_header: Option<String>,
        mut custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        self.apply_exec_headers(&auth_header, &mut custom_headers)
            .await?;
        let res = self
            .inner
            .post_message(uri, message, session_id, auth_header, custom_headers)
            .await;
        self.handle_result(res).await
    }

    async fn post_message_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_header: Option<String>,
        mut custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        self.apply_exec_headers(&auth_header, &mut custom_headers)
            .await?;
        let res = self
            .inner
            .post_message_with_max_sse_event_size(
                uri,
                message,
                session_id,
                auth_header,
                custom_headers,
                max_sse_event_size,
            )
            .await;
        self.handle_result(res).await
    }

    async fn post_message_with_response_limits(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_header: Option<String>,
        mut custom_headers: HashMap<HeaderName, HeaderValue>,
        limits: StreamableHttpResponseLimits,
    ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        self.apply_exec_headers(&auth_header, &mut custom_headers)
            .await?;
        let res = self
            .inner
            .post_message_with_response_limits(
                uri,
                message,
                session_id,
                auth_header,
                custom_headers,
                limits,
            )
            .await;
        self.handle_result(res).await
    }

    async fn delete_session(
        &self,
        uri: Arc<str>,
        session_id: Arc<str>,
        auth_header: Option<String>,
        mut custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<(), StreamableHttpError<Self::Error>> {
        self.apply_exec_headers(&auth_header, &mut custom_headers)
            .await?;
        let res = self
            .inner
            .delete_session(uri, session_id, auth_header, custom_headers)
            .await;
        self.handle_result(res).await
    }

    async fn get_stream(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        auth_header: Option<String>,
        mut custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<BoxStream<'static, Result<Sse, SseError>>, StreamableHttpError<Self::Error>> {
        self.apply_exec_headers(&auth_header, &mut custom_headers)
            .await?;
        let res = self
            .inner
            .get_stream(uri, session_id, last_event_id, auth_header, custom_headers)
            .await;
        self.handle_result(res).await
    }

    async fn get_stream_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        auth_header: Option<String>,
        mut custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> Result<BoxStream<'static, Result<Sse, SseError>>, StreamableHttpError<Self::Error>> {
        self.apply_exec_headers(&auth_header, &mut custom_headers)
            .await?;
        let res = self
            .inner
            .get_stream_with_max_sse_event_size(
                uri,
                session_id,
                last_event_id,
                auth_header,
                custom_headers,
                max_sse_event_size,
            )
            .await;
        self.handle_result(res).await
    }
}
