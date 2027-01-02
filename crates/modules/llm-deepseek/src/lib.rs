#![forbid(unsafe_code)]

use irmind_app::{
    AppError, CompletionRequest, LlmPort, ModelStream,
    modules::{ConfigField, Module, ModuleConfig, ModuleManifest, ModulePort, ModuleRegistry},
};
use irmind_llm_chat_completions::{ChatCompletionsClient, ChatProfile};
use secrecy::ExposeSecret;

pub const MODULE_ID: &str = "llm-deepseek";
const BASE_URL: &str = "https://api.deepseek.com/";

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
            name: "IRMIND_DEEPSEEK_BASE_URL",
            required: false,
            secret: false,
        },
        ConfigField {
            name: "IRMIND_DEEPSEEK_MODEL",
            required: true,
            secret: false,
        },
        ConfigField {
            name: "DEEPSEEK_API_KEY",
            required: true,
            secret: true,
        },
    ],
};

pub struct DeepSeek(ChatCompletionsClient);

impl DeepSeek {
    pub fn from_config(config: &ModuleConfig) -> Result<Self, AppError> {
        let model = config.required_value("IRMIND_DEEPSEEK_MODEL")?;
        let key = config
            .required_secret("DEEPSEEK_API_KEY")?
            .expose_secret()
            .to_owned();
        Ok(Self(
            ChatCompletionsClient::new_with_profile(
                config.value("IRMIND_DEEPSEEK_BASE_URL").unwrap_or(BASE_URL),
                model,
                Some(key),
                ChatProfile::DeepSeek,
            )?
            .with_output_configuration(
                config.value("IRMIND_MODEL_MAX_OUTPUT_TOKENS"),
                config.value("IRMIND_MODEL_OUTPUT_REQUIRED"),
            )?
            .with_context_configuration(config.value("IRMIND_MODEL_CONTEXT_BYTES"))?,
        ))
    }
}

impl Module for DeepSeek {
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

#[irmind_app::async_trait]
impl LlmPort for DeepSeek {
    fn context_profile(&self) -> irmind_app::ModelContextProfile {
        self.0.context_profile()
    }

    fn output_profile(&self) -> irmind_app::ModelOutputProfile {
        self.0.output_profile()
    }
    fn descriptor(&self) -> String {
        self.0.descriptor_for(MODULE_ID)
    }
    fn case_request_bounds(
        &self,
        request: &CompletionRequest,
    ) -> Result<Option<irmind_app::ModelRequestBounds>, AppError> {
        self.0.case_request_bounds(request)
    }
    fn case_summary_bounds(
        &self,
        request: &CompletionRequest,
    ) -> Result<Option<irmind_app::ModelRequestBounds>, AppError> {
        self.0.case_summary_bounds(request)
    }
    async fn complete_case_summary(
        &self,
        request: CompletionRequest,
        bounds: Option<irmind_app::ModelRequestBounds>,
        cancel: &irmind_app::CancellationToken,
    ) -> Result<ModelStream, AppError> {
        self.0.complete_case_summary(request, bounds, cancel).await
    }
    async fn complete_case_request(
        &self,
        request: CompletionRequest,
        bounds: Option<irmind_app::ModelRequestBounds>,
        cancel: &irmind_app::CancellationToken,
    ) -> Result<ModelStream, AppError> {
        self.0.complete_case_request(request, bounds, cancel).await
    }
    async fn complete(
        &self,
        request: CompletionRequest,
        cancel: &irmind_app::CancellationToken,
    ) -> Result<ModelStream, AppError> {
        self.0.complete(request, cancel).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn registers_provider_under_its_own_module_id() {
        let inner = ChatCompletionsClient::new_with_profile(
            "http://127.0.0.1:11434/v1/",
            "test-model",
            None,
            ChatProfile::DeepSeek,
        )
        .unwrap();
        let mut registry = ModuleRegistry::new();
        let mut config = ModuleConfig::new();
        config.insert_value("IRMIND_DEEPSEEK_MODEL", "test-model".into());
        config.insert_secret(
            "DEEPSEEK_API_KEY",
            secrecy::SecretString::from("test-secret".to_owned()),
        );
        registry
            .register(Box::new(DeepSeek(inner)), &config)
            .unwrap();
        irmind_testkit::run_llm_contract(registry.llm(MODULE_ID).unwrap()).unwrap();
        let descriptor = registry.llm(MODULE_ID).unwrap().descriptor();
        assert!(descriptor.contains(&format!("module={MODULE_ID}")));
        assert!(descriptor.contains("model=test-model"));
    }
}
