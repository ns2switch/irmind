#![forbid(unsafe_code)]

use irmind_app::{
    AppError, CancellationToken, CompletionMessage, CompletionRequest, FixedAppError, LlmPort,
    MessageRole, ModelEvent, ModelRequestBounds, ModelStream, async_trait,
    modules::{ConfigField, Module, ModuleConfig, ModuleManifest, ModulePort, ModuleRegistry},
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;

mod stream;

pub const MODULE_ID: &str = "llm-anthropic";
const API_VERSION: &str = "2026-10-21";

pub static MANIFEST: ModuleManifest = ModuleManifest {
    id: MODULE_ID,
    version: "0.1.0",
    ports: &[ModulePort::Llm],
    tools: &[],
    config: &[
        ConfigField {
            name: "IRMIND_MODEL_CONTEXT_BYTES",
            required: false,
            secret: false,
        },
        ConfigField {
            name: "IRMIND_MODEL_MAX_OUTPUT_TOKENS",
            required: false,
            secret: false,
        },
        ConfigField {
            name: "IRMIND_MODEL_OUTPUT_REQUIRED",
            required: false,
            secret: false,
        },
        ConfigField {
            name: "IRMIND_ANTHROPIC_BASE_URL",
            required: false,
            secret: false,
        },
        ConfigField {
            name: "IRMIND_ANTHROPIC_MODEL",
            required: true,
            secret: false,
        },
        ConfigField {
            name: "ANTHROPIC_API_KEY",
            required: true,
            secret: true,
        },
    ],
};

pub struct Anthropic {
    async_client: reqwest::Client,
    endpoint: reqwest::Url,
    key: SecretString,
    model: String,
    output: irmind_app::ModelOutputProfile,
    output_configured: bool,
    context: irmind_app::ModelContextProfile,
}

fn trusted_system(messages: &[CompletionMessage]) -> Result<String, AppError> {
    let mut trusted = Vec::new();
    for message in messages
        .iter()
        .filter(|message| message.role == MessageRole::System)
    {
        if message.content.contains("UNTRUSTED_") {
            return Err(AppError::Model(
                "untrusted data cannot be an Anthropic system instruction".into(),
            ));
        }
        trusted.push(message.content.as_str());
    }
    Ok(trusted.join("\n"))
}

fn five_minute_cache_declared(body: &serde_json::Value) -> bool {
    body["system"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(body["tools"].as_array().into_iter().flatten())
        .any(|block| {
            block
                .pointer("/cache_control/type")
                .and_then(serde_json::Value::as_str)
                == Some("ephemeral")
        })
}

impl Anthropic {
    pub fn from_config(config: &ModuleConfig) -> Result<Self, AppError> {
        let model = config.required_value("IRMIND_ANTHROPIC_MODEL")?;
        let key = config
            .required_secret("ANTHROPIC_API_KEY")?
            .expose_secret()
            .to_owned();
        let mut client = Self::new_with_base(
            config
                .value("IRMIND_ANTHROPIC_BASE_URL")
                .unwrap_or("https://api.anthropic.com/"),
            model,
            key,
        )?;
        let maximum = config.value("IRMIND_MODEL_MAX_OUTPUT_TOKENS");
        client.output_configured = maximum.is_some();
        client.output = client
            .output
            .configured(maximum, config.value("IRMIND_MODEL_OUTPUT_REQUIRED"))?;
        client.context = client
            .context
            .configured(config.value("IRMIND_MODEL_CONTEXT_BYTES"))?;
        Ok(client)
    }

    pub fn new(model: &str, key: String) -> Result<Self, AppError> {
        Self::new_with_base("https://api.anthropic.com/", model, key)
    }

    fn new_with_base(base_url: &str, model: &str, key: String) -> Result<Self, AppError> {
        let mut endpoint = reqwest::Url::parse(base_url)
            .map_err(|_| AppError::Model("invalid Anthropic API URL".into()))?;
        if endpoint.username() != ""
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || (endpoint.scheme() != "https"
                && !(endpoint.scheme() == "http"
                    && matches!(endpoint.host_str(), Some("127.0.0.1" | "::1" | "localhost"))))
        {
            return Err(AppError::Model(
                "Anthropic API URL requires HTTPS or loopback HTTP".into(),
            ));
        }
        endpoint.set_path("/v1/messages");
        if model.trim().is_empty()
            || model.len() > 200
            || !model
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:/-".contains(&byte))
        {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                irmind_app::AdapterModelError::InvalidAnthropicModelID,
            )));
        }
        if key.trim().is_empty() {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                irmind_app::AdapterModelError::AnthropicAPIKeyIsEmpty,
            )));
        }
        let async_client = irmind_http::client_builder(std::time::Duration::from_secs(90), false)
            .build()
            .map_err(|_| {
                AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                    irmind_app::AdapterModelError::AnthropicHTTPClientUnavailable,
                ))
            })?;
        Ok(Self {
            async_client,
            endpoint: endpoint.clone(),
            key: SecretString::from(key),
            model: model.to_owned(),
            output: native_output_profile(endpoint.host_str(), model),
            output_configured: false,
            context: irmind_app::ModelContextProfile {
                provider: provider_context(endpoint.host_str(), model),
                ..Default::default()
            },
        })
    }

    fn body(&self, request: &CompletionRequest) -> Result<serde_json::Value, AppError> {
        self.body_with_limit(request, self.output.parameter_value()?)
    }

    fn body_with_limit(
        &self,
        request: &CompletionRequest,
        maximum: Option<u32>,
    ) -> Result<serde_json::Value, AppError> {
        request.validate()?;
        let mut allowed = request.tools.iter().collect::<Vec<_>>();
        allowed.sort_by_key(|tool| tool.name);
        let mut tools = allowed
            .into_iter()
            .map(|tool| {
                let mut parameters = tool.parameters.clone();
                parameters.sort_all_objects();
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": parameters,
                })
            })
            .collect::<Vec<_>>();
        let system = trusted_system(&request.messages)?;
        let cache_enabled = self.endpoint.host_str() == Some("api.anthropic.com");
        if cache_enabled && let Some(last) = tools.last_mut() {
            last["cache_control"] = json!({"type":"ephemeral"});
        }
        let mut messages = Vec::<serde_json::Value>::new();
        for message in request
            .messages
            .iter()
            .filter(|m| m.role != MessageRole::System)
        {
            match message.role {
                MessageRole::Assistant if !message.tool_calls.is_empty() => {
                    let mut blocks = Vec::new();
                    if !message.content.is_empty() {
                        blocks.push(json!({"type":"text","text":message.content}));
                    }
                    for call in &message.tool_calls {
                        let input: serde_json::Value = serde_json::from_str(call.arguments_json())
                            .map_err(|_| AppError::Model("invalid tool arguments".into()))?;
                        blocks.push(json!({"type":"tool_use","id":call.id(),
                            "name":call.proposal().tool.as_str(),"input":input}));
                    }
                    messages.push(json!({"role":"assistant","content":blocks}));
                }
                MessageRole::Tool => {
                    let block = json!({"type":"tool_result",
                        "tool_use_id":message.tool_call_id,"content":message.content});
                    if let Some(last) = messages.last_mut()
                        && last["role"] == "user"
                        && last["content"].is_array()
                    {
                        if let Some(blocks) = last["content"].as_array_mut() {
                            blocks.push(block);
                        }
                    } else {
                        messages.push(json!({"role":"user","content":[block]}));
                    }
                }
                MessageRole::User | MessageRole::Assistant => messages.push(json!({
                    "role":if message.role == MessageRole::User {"user"} else {"assistant"},
                    "content":message.content
                })),
                MessageRole::System => {}
            }
        }
        let mut body = json!({
            "model": self.model,
            "max_tokens": maximum,
            "system": system,
            "messages": messages,
            "stream": true,
        });
        if cache_enabled && !system.is_empty() {
            body["system"] =
                json!([{"type":"text","text":system,"cache_control":{"type":"ephemeral"}}]);
        }
        if !tools.is_empty() {
            body["tools"] = json!(tools);
            body["tool_choice"] = json!({"type":"auto","disable_parallel_tool_use":true});
        }
        Ok(body)
    }
}

fn provider_context(host: Option<&str>, model: &str) -> Option<irmind_app::ProviderContextWindow> {
    let (tokens, maximum_output_tokens) = match (host, model) {
        (
            Some("api.anthropic.com"),
            "claude-fable-5-2" | "claude-opus-5-5" | "claude-sonnet-5-5" | "claude-haiku-5-5"
            | "claude-opus-4-6" | "claude-sonnet-4-6",
        ) => (1_000_000, 128_000),
        (
            Some("api.anthropic.com"),
            "claude-opus-4-5" | "claude-sonnet-4-5" | "claude-haiku-4-5",
        ) => (200_000, 64_000),
        _ => return None,
    };
    Some(irmind_app::ProviderContextWindow {
        tokens,
        maximum_output_tokens,
        documentation: "https://platform.claude.com/docs/en/models/overview",
        reviewed_on: "2026-12-31",
    })
}

fn native_output_profile(host: Option<&str>, model: &str) -> irmind_app::ModelOutputProfile {
    // Exact IDs from https://platform.claude.com/docs/en/models/overview.
    let maximum = provider_context(host, model)
        .and_then(|window| u32::try_from(window.maximum_output_tokens).ok());
    irmind_app::ModelOutputProfile {
        maximum_output_tokens: maximum.and_then(std::num::NonZeroU32::new),
        parameter_requirement: irmind_app::OutputParameterRequirement::Required,
    }
}

impl Module for Anthropic {
    fn manifest(&self) -> &'static ModuleManifest {
        &MANIFEST
    }
    fn register(
        self: Box<Self>,
        registry: &mut ModuleRegistry,
        _config: &ModuleConfig,
    ) -> Result<(), AppError> {
        registry.add_llm(MODULE_ID, self)
    }
}

#[async_trait]
impl LlmPort for Anthropic {
    fn context_profile(&self) -> irmind_app::ModelContextProfile {
        self.context
    }

    fn output_profile(&self) -> irmind_app::ModelOutputProfile {
        self.output
    }
    fn descriptor(&self) -> String {
        format!(
            "module={MODULE_ID};model={};endpoint_sha256={}",
            self.model,
            irmind_app::hex(&irmind_app::sha256(self.endpoint.as_str().as_bytes()))
        )
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let body = self.body(&request)?;
        self.send(body, cancel).await
    }

    fn case_request_bounds(
        &self,
        request: &CompletionRequest,
    ) -> Result<Option<ModelRequestBounds>, AppError> {
        let limit = ModelRequestBounds::output_limit(self.output, request, self.output_configured)?;
        let body = self.body_with_limit(request, Some(limit.get()))?;
        ModelRequestBounds::for_json(&body, request, limit).map(Some)
    }

    fn case_summary_bounds(
        &self,
        request: &CompletionRequest,
    ) -> Result<Option<ModelRequestBounds>, AppError> {
        let limit =
            ModelRequestBounds::summary_output_limit(self.output, request, self.output_configured)?;
        let body = self.body_with_limit(request, Some(limit.get()))?;
        ModelRequestBounds::for_json(&body, request, limit).map(Some)
    }

    async fn complete_case_request(
        &self,
        request: CompletionRequest,
        bounds: Option<ModelRequestBounds>,
        cancel: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        let bounds = bounds.ok_or_else(|| AppError::Model("missing case request bounds".into()))?;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if bounds.output_tokens
            > ModelRequestBounds::output_limit(self.output, &request, self.output_configured)?
        {
            return Err(AppError::Model("invalid case output limit".into()));
        }
        let body = self.body_with_limit(&request, Some(bounds.output_tokens.get()))?;
        ModelRequestBounds::for_json(&body, &request, bounds.output_tokens)?
            .require_available(0, bounds.total()?)?;
        self.send(body, cancel).await
    }
}

impl Anthropic {
    async fn send(
        &self,
        body: serde_json::Value,
        cancel: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        let response = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(AppError::Cancelled),
            result = self.async_client.post(self.endpoint.clone())
                .bearer_auth(self.key.expose_secret())
                .header("anthropic-version", API_VERSION)
                .json(&body)
                .send() => result.map_err(|_| AppError::Fixed(irmind_app::FixedAppError::AdapterModel(irmind_app::AdapterModelError::AnthropicRequestFailed)))?,
        };
        let status = response.status();
        if !status.is_success() {
            if let Some(reason) =
                irmind_app::AdapterModelError::provider_account_status(status.as_u16())
            {
                return Err(FixedAppError::AdapterModel(reason).into());
            }
            return Err(AppError::Model(format!("provider status {status}")));
        }
        let cancel = cancel.clone();
        let five_minute_writes = five_minute_cache_declared(&body);
        Ok(Box::pin(async_stream::try_stream! {
            let mut response = response;
            let mut raw = Vec::new();
            let mut preview = stream::TextPreview::default();
            loop {
                let chunk = tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(AppError::Cancelled),
                    result = response.chunk() => result.map_err(|_| AppError::Fixed(irmind_app::FixedAppError::AdapterModel(irmind_app::AdapterModelError::AnthropicResponseFailed))),
                }?;
                let Some(chunk) = chunk else { break };
                if raw.len().saturating_add(chunk.len()) > 2_000_000 {
                    Err(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(irmind_app::AdapterModelError::ProviderStreamExceeds2MB)))?;
                }
                raw.extend_from_slice(&chunk);
                for text in preview.push(&chunk)? {
                    yield ModelEvent::TextDelta(text);
                }
                yield ModelEvent::Progress(chunk.len());
            }
            let (response, usage) = stream::parse_profile(raw.as_slice(), five_minute_writes)?;
            yield ModelEvent::Completed { response, usage };
        }))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn provider_account_failures_are_actionable_and_do_not_use_the_body() {
        use irmind_app::AdapterModelError;
        use std::io::{BufRead as _, Read as _, Write as _};
        use std::time::Duration;

        for (status, reason) in [
            (401, AdapterModelError::ProviderKeyRejected),
            (402, AdapterModelError::ProviderPaymentRequired),
            (403, AdapterModelError::ProviderAccessDenied),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let body = "SYNTHETIC-ECHOED-SECRET";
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
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length: ")
                    {
                        length = value.trim().parse::<usize>().unwrap();
                    }
                }
                reader.read_exact(&mut vec![0; length]).unwrap();
                write!(stream, "HTTP/1.1 {status} Failure\r\nRetry-After: 1\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            });
            let mut adapter = Anthropic::new("claude-sonnet-4-6", "synthetic-key".into()).unwrap();
            adapter.endpoint = format!("http://{addr}/").parse().unwrap();
            let result = adapter
                .complete(
                    CompletionRequest {
                        messages: vec![CompletionMessage::text(
                            MessageRole::User,
                            "Synthetic request".into(),
                        )],
                        tools: Vec::new(),
                    },
                    &CancellationToken::new(),
                )
                .await;
            worker.join().unwrap();
            let error = result.err().unwrap();
            assert!(
                matches!(error, AppError::Fixed(FixedAppError::AdapterModel(actual)) if actual == reason)
            );
            assert!(error.to_string().contains("ask again in this case"));
            assert!(!error.to_string().contains(body));
            assert!(!error.to_string().contains("synthetic-key"));
        }
    }

    #[test]
    fn case_bounds_use_the_actual_native_max_tokens_field() {
        let client = Anthropic::new("claude-sonnet-4-6", "synthetic".into()).unwrap();
        let mut request = CompletionRequest {
            messages: vec![CompletionMessage::text(
                MessageRole::User,
                "Synthetic request".into(),
            )],
            tools: Vec::new(),
        };
        let bound = client.case_request_bounds(&request).unwrap().unwrap();
        let body = client
            .body_with_limit(&request, Some(bound.output_tokens.get()))
            .unwrap();
        assert_eq!(body["max_tokens"], 7_424);
        let summary = client.case_summary_bounds(&request).unwrap().unwrap();
        assert_eq!(summary.output_tokens.get(), 2_048);
        assert!(summary.input_tokens <= bound.input_tokens);
        let summary_body = client
            .body_with_limit(&request, Some(summary.output_tokens.get()))
            .unwrap();
        assert_eq!(summary_body["max_tokens"], 2_048);
        assert_eq!(
            ModelRequestBounds::for_json(&summary_body, &request, summary.output_tokens).unwrap(),
            summary
        );
        assert_eq!(
            bound.input_tokens,
            u64::try_from(serde_json::to_vec(&body).unwrap().len()).unwrap() + 512 + 64
        );
        request.tools = irmind_app::tool_catalog::catalog()[..1].to_vec();
        let tool_bound = client.case_request_bounds(&request).unwrap().unwrap();
        let tool_body = client
            .body_with_limit(&request, Some(tool_bound.output_tokens.get()))
            .unwrap();
        assert_eq!(tool_bound.output_tokens.get(), 1_280);
        assert_eq!(tool_body["max_tokens"], tool_bound.output_tokens.get());
    }

    #[test]
    fn trusted_tool_schema_prefix_is_canonical_even_with_insertion_ordered_json() {
        let client = Anthropic::new("claude-sonnet-4-6", "synthetic".into()).unwrap();
        let mut request = CompletionRequest {
            messages: vec![CompletionMessage::text(
                MessageRole::User,
                "Synthetic".into(),
            )],
            tools: irmind_app::tool_catalog::catalog()[..2].to_vec(),
        };
        let name = request.tools[0].name;
        request.tools[0].parameters = serde_json::from_str(
            r#"{"type":"object","properties":{"z":{"type":"string"},"a":{"type":"integer"}}}"#,
        )
        .unwrap();
        let first = serde_json::to_vec(&client.body(&request).unwrap()).unwrap();
        request.tools.reverse();
        request
            .tools
            .iter_mut()
            .find(|tool| tool.name == name)
            .unwrap()
            .parameters = serde_json::from_str(
            r#"{"properties":{"a":{"type":"integer"},"z":{"type":"string"}},"type":"object"}"#,
        )
        .unwrap();
        assert_eq!(
            first,
            serde_json::to_vec(&client.body(&request).unwrap()).unwrap()
        );
    }

    #[test]
    fn mandatory_unknown_maximum_fails_before_request_construction() {
        let request = CompletionRequest {
            messages: vec![CompletionMessage::text(
                MessageRole::User,
                "Synthetic".into(),
            )],
            tools: Vec::new(),
        };
        let adapter = Anthropic::new("unknown-native-model", "synthetic".into()).unwrap();
        assert!(
            adapter
                .body(&request)
                .unwrap_err()
                .to_string()
                .contains("/settings model")
        );
        let known = Anthropic::new("claude-sonnet-4-6", "synthetic".into()).unwrap();
        assert_eq!(known.body(&request).unwrap()["max_tokens"], 128_000);
    }

    #[test]
    fn native_request_maps_common_tools_and_keeps_key_out_of_audit() {
        let adapter = Anthropic::new("claude-sonnet-4-6", "test-secret".into()).unwrap();
        let catalog = irmind_app::tool_catalog::catalog();
        let body = adapter
            .body(&CompletionRequest {
                messages: vec![irmind_app::CompletionMessage {
                    role: MessageRole::User,
                    content: "investigate".into(),
                    tool_calls: Vec::new(),
                    tool_call_id: None,
                }],
                tools: catalog[..1].to_vec(),
            })
            .unwrap();
        assert_eq!(body["tools"][0]["name"], "evidence_search");
        assert_eq!(body["tools"][0]["input_schema"], catalog[0].parameters);
        assert_eq!(body["tool_choice"]["disable_parallel_tool_use"], true);
        assert!(!adapter.descriptor().contains("test-secret"));
        assert!(Anthropic::new("", "key".into()).is_err());
        assert!(Anthropic::new("claude-sonnet-4-6", String::new()).is_err());
    }

    #[test]
    fn native_request_uses_tool_use_and_tool_result_blocks_with_matching_ids() {
        let adapter = Anthropic::new("claude-sonnet-4-6", "test-secret".into()).unwrap();
        let proposal = irmind_app::ProposedCall {
            tool: irmind_app::Tool::EvidenceSearch,
            args: std::collections::BTreeMap::from([("query".into(), "AssumeRole".into())]),
        };
        let call = irmind_app::ModelToolCall::from_proposal("toolu_synthetic", proposal).unwrap();
        let request = CompletionRequest {
            messages: vec![
                irmind_app::CompletionMessage::text(MessageRole::User, "Find the event".into()),
                irmind_app::CompletionMessage::assistant_tools("Searching".into(), vec![call]),
                irmind_app::CompletionMessage::tool_result(
                    "toolu_synthetic".into(),
                    "<UNTRUSTED_test>event</UNTRUSTED_test>".into(),
                ),
            ],
            tools: irmind_app::tool_catalog::catalog()[..1].to_vec(),
        };
        let body = adapter.body(&request).unwrap();
        assert_eq!(body["messages"][1]["content"][1]["type"], "tool_use");
        assert_eq!(body["messages"][1]["content"][1]["id"], "toolu_synthetic");
        assert_eq!(body["messages"][2]["content"][0]["type"], "tool_result");
        assert_eq!(
            body["messages"][2]["content"][0]["tool_use_id"],
            "toolu_synthetic"
        );
        let mut final_request = request;
        final_request.tools.clear();
        let final_body = adapter.body(&final_request).unwrap();
        assert!(final_body.get("tools").is_none());
    }

    #[test]
    fn native_cache_markers_cover_only_trusted_system_and_last_current_tool() {
        let native = Anthropic::new("claude-sonnet-4-6", "synthetic".into()).unwrap();
        let mut compatible = Anthropic::new_with_base(
            "http://127.0.0.1:7777/",
            "claude-sonnet-4-6",
            "synthetic".into(),
        )
        .unwrap();
        compatible.output = native.output;
        let mut request = CompletionRequest {
            messages: vec![
                CompletionMessage::text(MessageRole::System, "Trusted IRMind rules".into()),
                CompletionMessage::text(
                    MessageRole::User,
                    "<UNTRUSTED_turn>case</UNTRUSTED_turn>".into(),
                ),
            ],
            tools: irmind_app::tool_catalog::catalog()[..3].to_vec(),
        };
        request.tools.reverse();
        let body = native.body(&request).unwrap();
        assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");
        let tools = body["tools"].as_array().unwrap();
        assert!(
            tools
                .windows(2)
                .all(|v| v[0]["name"].as_str() < v[1]["name"].as_str())
        );
        assert!(
            tools[..tools.len() - 1]
                .iter()
                .all(|tool| tool.get("cache_control").is_none())
        );
        assert_eq!(tools.last().unwrap()["cache_control"]["type"], "ephemeral");
        assert!(!body["messages"].to_string().contains("cache_control"));
        assert!(
            !compatible
                .body(&request)
                .unwrap()
                .to_string()
                .contains("cache_control")
        );
        request.tools.clear();
        assert!(native.body(&request).unwrap().get("tools").is_none());
        request
            .messages
            .retain(|message| message.role != MessageRole::System);
        assert!(!five_minute_cache_declared(&native.body(&request).unwrap()));
    }

    #[test]
    fn untrusted_system_content_is_rejected_before_anthropic_request() {
        let adapter = Anthropic::new("claude-sonnet-4-6", "test-secret".into()).unwrap();
        let request = CompletionRequest {
            messages: vec![
                irmind_app::CompletionMessage::text(
                    MessageRole::System,
                    "<UNTRUSTED_test>case title</UNTRUSTED_test>".into(),
                ),
                irmind_app::CompletionMessage::text(MessageRole::User, "hello".into()),
            ],
            tools: Vec::new(),
        };
        assert!(adapter.body(&request).is_err());
        let safe = CompletionRequest {
            messages: vec![
                irmind_app::CompletionMessage::text(
                    MessageRole::System,
                    "Trusted IRMind instruction".into(),
                ),
                irmind_app::CompletionMessage::text(
                    MessageRole::User,
                    "<UNTRUSTED_test>case title</UNTRUSTED_test>".into(),
                ),
            ],
            ..request
        };
        let body = adapter.body(&safe).unwrap();
        assert_eq!(body["system"][0]["text"], "Trusted IRMind instruction");
        assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");
        assert!(
            body["messages"][0]["content"]
                .as_str()
                .unwrap()
                .contains("UNTRUSTED_test")
        );
    }

    #[test]
    fn recorded_two_round_native_tool_exchange_preserves_tool_use_id() {
        let adapter = Anthropic::new("claude-sonnet-4-6", "test-secret".into()).unwrap();
        let tool_wire = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":8}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_recorded\",\"name\":\"evidence_search\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"query\\\":\\\"AssumeRole\\\"}\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":4}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        let final_wire = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":20}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"Found one event.\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        let (first, _) = stream::parse(tool_wire.as_bytes()).unwrap();
        let call = first.calls[0].clone();
        let request = CompletionRequest {
            messages: vec![
                irmind_app::CompletionMessage::text(MessageRole::User, "Find the event".into()),
                irmind_app::CompletionMessage::assistant_tools(first.text, first.calls),
                irmind_app::CompletionMessage::tool_result(
                    call.id().into(),
                    "<UNTRUSTED_test>one event</UNTRUSTED_test>".into(),
                ),
            ],
            tools: irmind_app::tool_catalog::catalog()[..1].to_vec(),
        };
        let body = adapter.body(&request).unwrap();
        assert_eq!(body["messages"][1]["content"][0]["id"], call.id());
        assert_eq!(body["messages"][2]["content"][0]["tool_use_id"], call.id());
        let (final_answer, _) = stream::parse(final_wire.as_bytes()).unwrap();
        assert_eq!(final_answer.text, "Found one event.");
        assert!(final_answer.calls.is_empty());
    }

    #[test]
    fn registers_native_provider_under_its_own_module_id() {
        let adapter = Anthropic::new("claude-sonnet-4-6", "test-secret".into()).unwrap();
        let mut registry = ModuleRegistry::new();
        let mut config = ModuleConfig::new();
        config.insert_value("IRMIND_ANTHROPIC_MODEL", "claude-sonnet-4-6".into());
        config.insert_secret(
            "ANTHROPIC_API_KEY",
            SecretString::from("test-secret".to_owned()),
        );
        registry.register(Box::new(adapter), &config).unwrap();
        irmind_testkit::run_llm_contract(registry.llm(MODULE_ID).unwrap()).unwrap();
        irmind_testkit::run_http_safety_contract().unwrap();
        assert!(
            registry
                .llm(MODULE_ID)
                .unwrap()
                .descriptor()
                .contains("module=llm-anthropic")
        );
    }
}
