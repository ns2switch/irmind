use irmind_app::{AdapterModelError, AppError, FixedAppError};
use std::error::Error as _;
use std::io::ErrorKind;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) fn retryable(reason: AdapterModelError, retry_after: Option<Duration>) -> AppError {
    AppError::ProviderRetryable {
        reason,
        retry_after,
    }
}

pub(super) fn request_failure(error: &reqwest::Error) -> AppError {
    // A generic connect error includes certificate failures. Require a
    // concrete socket refusal before HTTPS negotiation, or a request timeout
    // outside connection setup.
    let mut source = error.source();
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && io.raw_os_error().is_some()
            && matches!(
                io.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::NetworkUnreachable
            )
        {
            return retryable(AdapterModelError::ProviderConnectionInterrupted, None);
        }
        source = cause.source();
    }
    if error.is_timeout() && !error.is_connect() {
        return retryable(AdapterModelError::ProviderConnectionInterrupted, None);
    }
    FixedAppError::AdapterModel(AdapterModelError::ProviderRequestFailed).into()
}

pub(super) fn response_failure(error: &reqwest::Error) -> AppError {
    let mut source = error.source();
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && matches!(
                io.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            )
        {
            return retryable(AdapterModelError::ProviderResponseFailed, None);
        }
        source = cause.source();
    }
    if error.is_timeout() {
        return retryable(AdapterModelError::ProviderResponseFailed, None);
    }
    FixedAppError::AdapterModel(AdapterModelError::ProviderResponseFailed).into()
}

pub(super) fn status_failure(response: &reqwest::Response) -> AppError {
    let status = response.status();
    if let Some(reason) = AdapterModelError::provider_account_status(status.as_u16()) {
        return FixedAppError::AdapterModel(reason).into();
    }
    let reason = match status.as_u16() {
        429 => AdapterModelError::ProviderRateLimited,
        500..=599 => AdapterModelError::ProviderServerError,
        _ => return AppError::Model(format!("provider status {status}")),
    };
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| parse_retry_after(header, SystemTime::now()));
    retryable(reason, retry_after)
}

fn parse_retry_after(header: &str, now: SystemTime) -> Option<Duration> {
    let header = header.trim();
    if !header.is_empty() && header.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(Duration::from_secs(header.parse().unwrap_or(u64::MAX)));
    }
    let mut parts = header.split_ascii_whitespace();
    let weekday = parts.next()?;
    let day = parts.next()?;
    let month = parts.next()?;
    let year = parts.next()?;
    let time = parts.next()?;
    if parts.next() != Some("GMT") || parts.next().is_some() || !weekday.ends_with(',') {
        return None;
    }
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = months.iter().position(|candidate| *candidate == month)? + 1;
    let instant = irmind_domain::IndexedTime::from_rfc3339(
        &format!("{year}-{month:02}-{day}T{time}Z"),
        false,
    )
    .ok()?;
    let timestamp = u64::try_from(instant.instant().unix_micros()).ok()?;
    let retry_at = UNIX_EPOCH.checked_add(Duration::from_micros(timestamp))?;
    Some(retry_at.duration_since(now).unwrap_or_default())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    async fn local_reply(
        wire: &str,
    ) -> Result<(irmind_app::ModelResponse, Option<irmind_app::ModelUsage>), AppError> {
        use std::io::{BufRead as _, Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let wire = wire.to_owned();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = std::io::BufReader::new(&stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                    length = value.trim().parse::<usize>().unwrap();
                }
            }
            reader.read_exact(&mut vec![0; length]).unwrap();
            if let Err(error) = stream.write_all(wire.as_bytes()) {
                assert!(matches!(
                    error.kind(),
                    ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                ));
            }
        });
        let result = local_request(&format!("http://{addr}/v1/")).await;
        worker.join().unwrap();
        result
    }

    async fn local_request(
        endpoint: &str,
    ) -> Result<(irmind_app::ModelResponse, Option<irmind_app::ModelUsage>), AppError> {
        use irmind_app::{
            CancellationToken, CompletionMessage, CompletionRequest, LlmPort, MessageRole,
        };
        let cancel = CancellationToken::new();
        let model = crate::ChatCompletionsClient::new(endpoint, "synthetic", None).unwrap();
        let events = model
            .complete(
                CompletionRequest {
                    messages: vec![CompletionMessage::text(
                        MessageRole::User,
                        "Synthetic".into(),
                    )],
                    tools: Vec::new(),
                },
                &cancel,
            )
            .await?;
        irmind_app::collect_model_stream(events, &cancel).await
    }

    #[tokio::test]
    async fn classifies_retryable_http_status_and_stream_cut_on_loopback() {
        let rate =
            local_reply("HTTP/1.1 429 Rate limited\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n")
                .await;
        assert!(matches!(rate, Err(AppError::ProviderRetryable {
            reason: AdapterModelError::ProviderRateLimited, retry_after: Some(delay),
        }) if delay == Duration::from_secs(2)));
        let server = local_reply("HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n").await;
        assert!(matches!(
            server,
            Err(AppError::ProviderRetryable {
                reason: AdapterModelError::ProviderServerError,
                ..
            })
        ));
        let cut = local_reply(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 16\r\n\r\n",
        )
        .await;
        assert!(matches!(
            cut,
            Err(AppError::ProviderRetryable {
                reason: AdapterModelError::ProviderResponseFailed,
                ..
            })
        ));
        let incomplete = local_reply("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        assert!(matches!(
            incomplete,
            Err(AppError::ProviderRetryable {
                reason: AdapterModelError::ProviderStreamIncomplete,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn provider_account_failures_are_actionable_and_do_not_use_the_body() {
        for (status, reason, hint) in [
            (401, AdapterModelError::ProviderKeyRejected, "keystore"),
            (
                402,
                AdapterModelError::ProviderPaymentRequired,
                "account balance",
            ),
            (
                403,
                AdapterModelError::ProviderAccessDenied,
                "can use this model",
            ),
        ] {
            let body = "SYNTHETIC-ECHOED-SECRET";
            let wire = format!(
                "HTTP/1.1 {status} Failure\r\nRetry-After: 1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let error = local_reply(&wire).await.unwrap_err();
            assert!(
                matches!(error, AppError::Fixed(FixedAppError::AdapterModel(actual)) if actual == reason)
            );
            assert!(error.to_string().contains(hint));
            assert!(!error.to_string().contains(body));
        }
    }

    #[tokio::test]
    async fn a_full_cited_summary_reaches_the_end_of_the_stream() {
        use serde_json::json;
        let mut summary = (0..50)
            .map(|index| format!("Fact [{index:064x}#1]"))
            .collect::<Vec<_>>()
            .join("\n");
        summary.push_str(&" ".repeat(4_000 - summary.len()));
        let body = format!(
            "data: {}\n\ndata: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
            json!({"choices":[{"index":0,"delta":{"content":summary}}]}),
            json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
            json!({"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":900,"total_tokens":912}})
        );
        let wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (reply, usage) = local_reply(&wire).await.unwrap();
        assert_eq!(reply.text, summary);
        assert_eq!(reply.text.len(), 4_000);
        assert!(!reply.truncated);
        assert_eq!(usage.unwrap().output_tokens, 900);
    }

    #[tokio::test]
    async fn stream_limit_can_be_hit_with_very_little_visible_text() {
        let visible =
            r#"data: {"choices":[{"index":0,"delta":{"content":"Short synthetic preview."}}]}"#;
        let reasoning_frame = r#"data: {"choices":[{"index":0,"delta":{"reasoning_content":"synthetic private data"}}]}"#;
        let stream = format!(
            "{visible}\n\n{}",
            format!("{reasoning_frame}\n\n").repeat(26_000)
        );
        let wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{stream}",
            stream.len()
        );
        let (answer, usage) = local_reply(&wire).await.unwrap();
        assert!(answer.text.starts_with("Short synthetic preview."));
        assert!(answer.text.contains("IRMind's security limit"));
        assert!(!answer.text.contains("synthetic private data"));
        assert!(usage.is_none());
    }

    #[tokio::test]
    async fn auth_and_tls_failures_are_distinct_from_socket_refusal() {
        let auth = local_reply("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n").await;
        assert!(matches!(
            auth,
            Err(AppError::Fixed(FixedAppError::AdapterModel(
                AdapterModelError::ProviderKeyRejected
            )))
        ));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let refused = local_request(&format!("http://{addr}/v1/")).await;
        assert!(matches!(
            refused,
            Err(AppError::ProviderRetryable {
                reason: AdapterModelError::ProviderConnectionInterrupted,
                ..
            })
        ));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut hello = [0; 16];
            socket.read_exact(&mut hello).unwrap();
            socket.write_all(b"this is not a TLS response").unwrap();
        });
        let tls = local_request(&format!("https://{addr}/v1/")).await;
        assert!(matches!(
            tls,
            Err(AppError::Fixed(FixedAppError::AdapterModel(
                AdapterModelError::ProviderRequestFailed
            )))
        ));
        worker.join().unwrap();
    }

    #[test]
    fn recognizes_retry_after_delta_and_http_date() {
        let now = UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(parse_retry_after("12", now), Some(Duration::from_secs(12)));
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:47 GMT", now),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:36 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("invalid", now), None);
    }
}
