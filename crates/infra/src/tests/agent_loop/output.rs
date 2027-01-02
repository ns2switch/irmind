use super::*;
use irmind_domain::AuditEventKind;

struct OutputModel {
    text: String,
    replies: Mutex<usize>,
    truncated_first: bool,
    truncate_followups: bool,
    fail_followup: bool,
    usage: ModelUsage,
}
#[async_trait]
impl LlmPort for OutputModel {
    async fn complete(
        &self,
        request: CompletionRequest,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        request.validate()?;
        let mut count = self.replies.lock().unwrap();
        let first = *count == 0;
        *count += 1;
        if !first && self.fail_followup {
            return Err(AppError::Model("synthetic continuation failure".into()));
        }
        if !first && self.truncated_first {
            assert!(request.tools.is_empty());
            assert!(request.messages.iter().any(|m| m.role == irmind_app::MessageRole::Assistant && m.content == self.text));
            assert!(
                request
                    .messages
                    .iter()
                    .filter(|m| m.role == irmind_app::MessageRole::System)
                    .all(|m| !m.content.contains("Synthetic"))
            );
        }
        let text = if first {
            self.text.clone()
        } else {
            " and the final part.".into()
        };
        Ok(irmind_app::single_completion_stream(
            ModelResponse {
                raw: text.clone(),
                text,
                calls: vec![],
                truncated: (first && self.truncated_first) || (!first && self.truncate_followups),
            },
            Some(self.usage),
        ))
    }
}
fn output_model(text: String, truncated: bool, output_tokens: u64) -> OutputModel {
    OutputModel {
        text,
        replies: Mutex::new(0),
        truncated_first: truncated,
        truncate_followups: false,
        fail_followup: false,
        usage: ModelUsage {
            cache: None,
            input_tokens: 20,
            output_tokens,
        },
    }
}

#[test]
fn a_128000_token_reported_answer_is_retained_signed_and_exported_in_full() {
    let (root, store, engine, id) = engine_fixture();
    // 128,000 synthetic word tokens, 640,000 UTF-8 bytes, provider-reported usage.
    // No claim is made about a real provider tokenizer.
    let text = "word ".repeat(128_000);
    let model = output_model(text.clone(), false, 128_000);
    let reply = engine
        .investigate(&id, "Explain the synthetic observations.", &model)
        .unwrap();
    assert_eq!(reply, text);
    let entries = store.entries(&id).unwrap();
    assert_eq!(
        entries
            .iter()
            .find(|e| e.kind == AuditEventKind::FinalAnswer)
            .unwrap()
            .payload,
        text
    );
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 128_020);
    for entry in &entries {
        assert!(serde_json::to_vec(entry).unwrap().len() <= 1024 * 1024);
    }
    engine.verify(&id).unwrap();
    engine.seal(&id).unwrap();
    let path = root.path().join("complete-answer.irmind");
    let key = irmind_app::export_case_with_originals(
        &engine,
        store.as_ref(),
        &id,
        &path,
        None,
        false,
        &CancellationToken::new(),
    )
    .unwrap();
    irmind_app::verify_export_details(&crate::LocalExportVerifier, &path, Some(&key)).unwrap();
    let exported = std::fs::read(path).unwrap();
    assert!(
        exported
            .windows(text.len())
            .any(|window| window == text.as_bytes())
    );
}

#[test]
fn the_builtin_ceiling_allows_a_larger_choice_without_changing_existing_allocations() {
    let (_root, store, engine, existing) = engine_fixture();
    let large = engine
        .create_case_with_model_budget(
            "Synthetic allocation",
            irmind_domain::Severity::Medium,
            "local",
            false,
            10_000_000,
        )
        .unwrap();
    let existing_status = engine.case_budget(&existing).unwrap();
    let large_status = engine.case_budget(&large.id).unwrap();
    assert_eq!(
        existing_status.require_effective().unwrap().model_tokens,
        2_000_000
    );
    assert_eq!(
        large_status.require_effective().unwrap().model_tokens,
        10_000_000
    );
    assert_eq!(store.entries(&large.id).unwrap().len(), 1);
    let managed = engine
        .with_policy(
            irmind_domain::PolicyRules {
                max_model_tokens_per_case: 3_000_000,
                ..irmind_domain::PolicyRules::default()
            },
            "c".repeat(64),
        )
        .unwrap();
    assert_eq!(
        managed
            .case_budget(&large.id)
            .unwrap()
            .require_effective()
            .unwrap()
            .model_tokens,
        3_000_000
    );
    assert!(
        managed
            .create_case_with_model_budget(
                "Synthetic allocation",
                irmind_domain::Severity::Medium,
                "local",
                false,
                3_000_001,
            )
            .is_err()
    );
}

#[test]
fn an_admitted_response_can_overdraw_but_the_next_request_does_not_start() {
    let (_root, store, engine, id) = engine_fixture();
    engine
        .change_case_budget(
            &id,
            irmind_app::CaseBudgetLimits {
                model_tokens: 100,
                tool_calls: 1000,
                cloud_bytes: 536_870_912_000,
            },
            false,
        )
        .unwrap();
    let model = output_model("The entire paid answer is retained.".into(), false, 200);
    let reply = engine
        .investigate(&id, "Explain the case.", &model)
        .unwrap();
    assert!(reply.starts_with(&model.text));
    assert!(reply.contains("/budget"));
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 220);
    let before = store
        .entries(&id)
        .unwrap()
        .iter()
        .filter(|e| e.kind == AuditEventKind::ModelRequest)
        .count();
    let next = engine.investigate(&id, "Explain again.", &model).unwrap();
    assert!(next.contains("/budget"));
    assert_eq!(*model.replies.lock().unwrap(), 1);
    let after = store
        .entries(&id)
        .unwrap()
        .iter()
        .filter(|e| e.kind == AuditEventKind::ModelRequest)
        .count();
    assert_eq!(before, after);
    engine.verify(&id).unwrap();
}

#[test]
fn preventive_budget_rejects_twenty_thousand_tokens_after_two_hundred_ninety_thousand() {
    let (_root, store, engine, id) = engine_fixture();
    engine
        .change_case_budget(
            &id,
            irmind_app::CaseBudgetLimits {
                model_tokens: 300_000,
                tool_calls: 1_000,
                cloud_bytes: 536_870_912_000,
            },
            false,
        )
        .unwrap();
    let first = output_model("A synthetic setup response.".into(), false, 289_980);
    engine
        .investigate(&id, "Accumulate synthetic usage.", &first)
        .unwrap();
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 290_000);
    let model = BoundedOutput {
        model: output_model("Synthetic response.".into(), false, 19_980),
        report_usage: true,
        reject_first: None,
    };
    let before = store
        .entries(&id)
        .unwrap()
        .iter()
        .filter(|e| e.kind == AuditEventKind::ModelRequest)
        .count();
    let answer = engine
        .investigate(&id, "Request more synthetic output.", &model)
        .unwrap();
    assert!(answer.contains("/budget"));
    assert_eq!(*model.model.replies.lock().unwrap(), 0);
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 290_000);
    assert_eq!(
        before,
        store
            .entries(&id)
            .unwrap()
            .iter()
            .filter(|e| e.kind == AuditEventKind::ModelRequest)
            .count()
    );
    engine.verify(&id).unwrap();
}

struct BoundedOutput {
    model: OutputModel,
    report_usage: bool,
    reject_first: Option<irmind_app::AdapterModelError>,
}

#[async_trait]
impl LlmPort for BoundedOutput {
    fn case_request_bounds(
        &self,
        _: &CompletionRequest,
    ) -> Result<Option<irmind_app::ModelRequestBounds>, AppError> {
        Ok(Some(irmind_app::ModelRequestBounds {
            input_tokens: 16_000,
            output_tokens: std::num::NonZeroU32::new(4_000).unwrap(),
        }))
    }

    async fn complete(
        &self,
        _: CompletionRequest,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        panic!("a budgeted case must not use the unbounded adapter entry point")
    }

    async fn complete_case_request(
        &self,
        request: CompletionRequest,
        bounds: Option<irmind_app::ModelRequestBounds>,
        cancel: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        assert_eq!(bounds.unwrap().total()?, 20_000);
        if let Some(reason) = self.reject_first {
            let mut replies = self.model.replies.lock().unwrap();
            if *replies == 0 {
                *replies += 1;
                return Err(if self.report_usage {
                    AppError::ProviderRejectedWithUsage {
                        reason,
                        usage: self.model.usage,
                    }
                } else {
                    AppError::Fixed(irmind_app::FixedAppError::AdapterModel(reason))
                });
            }
            if reason == irmind_app::AdapterModelError::UnknownProviderTool {
                assert!(request.messages.iter().any(|message| {
                    message.role == irmind_app::MessageRole::System
                        && message.content.contains("No proposed tool was executed")
                }));
                assert!(!request.messages.iter().any(|message| {
                    message.role == irmind_app::MessageRole::Tool || !message.tool_calls.is_empty()
                }));
            }
        }
        if self.report_usage {
            return self.model.complete(request, cancel).await;
        }
        *self.model.replies.lock().unwrap() += 1;
        Ok(irmind_app::single_completion_stream(
            ModelResponse {
                text: "Response without usage.".into(),
                raw: "Response without usage.".into(),
                calls: vec![],
                truncated: false,
            },
            None,
        ))
    }
}

#[test]
fn usage_missing_from_two_responses_charges_each_reservation_and_keeps_case_usable() {
    let (_root, store, engine, id) = engine_fixture();
    let model = BoundedOutput {
        model: output_model("Response without usage.".into(), false, 0),
        report_usage: false,
        reject_first: None,
    };
    for _ in 0..2 {
        let response = engine
            .investigate(&id, "Make one synthetic request.", &model)
            .unwrap();
        assert!(response.contains("Response without usage."));
    }
    let entries = store.entries(&id).unwrap();
    let receipts: Vec<_> = entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::ModelUsage)
        .map(|entry| serde_json::from_str::<irmind_app::UsageEvent>(&entry.payload).unwrap())
        .collect();
    assert_eq!(receipts.len(), 2);
    assert!(
        receipts
            .iter()
            .all(|receipt| receipt.unconfirmed_request.is_some())
    );
    let usage = engine.case_budget(&id).unwrap().usage;
    assert_eq!(usage.model_tokens, 40_000);
    assert_eq!(usage.unconfirmed_model_tokens, 40_000);
    assert_eq!(usage.unconfirmed_model_requests, 2);
    assert_eq!(*model.model.replies.lock().unwrap(), 2);
    engine.verify(&id).unwrap();
}

struct LostOutput {
    after_delta: bool,
    account_status: Option<irmind_app::AdapterModelError>,
}

#[async_trait]
impl LlmPort for LostOutput {
    fn case_request_bounds(
        &self,
        _: &CompletionRequest,
    ) -> Result<Option<irmind_app::ModelRequestBounds>, AppError> {
        Ok(Some(irmind_app::ModelRequestBounds {
            input_tokens: 16_000,
            output_tokens: std::num::NonZeroU32::new(4_000).unwrap(),
        }))
    }

    async fn complete(
        &self,
        _: CompletionRequest,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        panic!("a budgeted case must not use the unbounded adapter entry point")
    }

    async fn complete_case_request(
        &self,
        _: CompletionRequest,
        _: Option<irmind_app::ModelRequestBounds>,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        use irmind_app::{AdapterModelError, FixedAppError, ModelEvent};

        if self.after_delta {
            let events = [
                Ok(ModelEvent::TextDelta(
                    "Unfinished synthetic response".into(),
                )),
                Err(
                    FixedAppError::AdapterModel(AdapterModelError::ProviderStreamIncomplete).into(),
                ),
            ];
            Ok(Box::pin(futures_util::stream::iter(events)))
        } else if let Some(reason) = self.account_status {
            Err(FixedAppError::AdapterModel(reason).into())
        } else {
            // A timeout before headers is reported as a fixed transport error.
            Err(FixedAppError::AdapterModel(AdapterModelError::AnthropicRequestFailed).into())
        }
    }
}

#[test]
fn transport_failures_settle_the_signed_bound_and_allow_followup() {
    for after_delta in [false, true] {
        let (_root, store, engine, id) = engine_fixture();
        let request = engine.investigate(
            &id,
            "Send a synthetic request.",
            &LostOutput {
                after_delta,
                account_status: None,
            },
        );
        assert!(request.is_err());
        let usage = engine.case_budget(&id).unwrap().usage;
        assert_eq!(usage.model_tokens, 20_000);
        assert_eq!(usage.unconfirmed_model_requests, 1);
        assert!(
            store
                .entries(&id)
                .unwrap()
                .iter()
                .any(|entry| entry.kind == AuditEventKind::ModelUsage)
        );
        engine.verify(&id).unwrap();

        let model = BoundedOutput {
            model: output_model("A bounded follow-up completed.".into(), false, 50),
            report_usage: true,
            reject_first: None,
        };
        let response = engine
            .investigate(&id, "Make another request.", &model)
            .unwrap();
        assert!(response.contains("A bounded follow-up completed."));
        assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 20_070);
        engine.verify(&id).unwrap();
    }
}

#[test]
fn provider_account_failure_keeps_the_question_and_allows_manual_retry() {
    for reason in [
        irmind_app::AdapterModelError::ProviderKeyRejected,
        irmind_app::AdapterModelError::ProviderPaymentRequired,
        irmind_app::AdapterModelError::ProviderAccessDenied,
    ] {
        let (_root, store, engine, case) = engine_fixture();
        let question = "Repeat this synthetic request after correcting access.";
        let failure = LostOutput {
            after_delta: false,
            account_status: Some(reason),
        };
        let error = engine.investigate(&case, question, &failure).unwrap_err();
        assert!(error.to_string().contains("ask again in this case"));
        let entries = store.entries(&case).unwrap();
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.kind == AuditEventKind::ModelRequest)
                .count(),
            1
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry.kind == AuditEventKind::Prompt && entry.payload == question)
        );
        let answer = engine
            .investigate(
                &case,
                question,
                &output_model("The manual retry worked.".into(), false, 50),
            )
            .unwrap();
        assert!(answer.contains("The manual retry worked."));
        engine.verify(&case).unwrap();
    }
}

#[test]
fn rejected_response_settles_documented_usage_without_executing_a_tool_or_blocking_followup() {
    let (_root, store, engine, id) = engine_fixture();
    let malformed = BoundedOutput {
        model: output_model(String::new(), false, 300),
        report_usage: true,
        reject_first: Some(irmind_app::AdapterModelError::InvalidProviderToolIndex),
    };
    let error = engine
        .investigate(&id, "Make one synthetic request.", &malformed)
        .unwrap_err();
    assert!(matches!(
        error,
        AppError::ProviderRejectedWithUsage {
            reason: irmind_app::AdapterModelError::InvalidProviderToolIndex,
            ..
        }
    ));
    let entries = store.entries(&id).unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == AuditEventKind::ModelError)
    );
    assert!(!entries.iter().any(|entry| matches!(
        entry.kind,
        AuditEventKind::ModelReply | AuditEventKind::ToolResult
    )));
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 320);

    let good = BoundedOutput {
        model: output_model("A bounded follow-up completed.".into(), false, 50),
        report_usage: true,
        reject_first: None,
    };
    let answer = engine
        .investigate(&id, "Make another synthetic request.", &good)
        .unwrap();
    assert!(answer.contains("A bounded follow-up completed."));
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 390);
    assert_eq!(*malformed.model.replies.lock().unwrap(), 1);
    assert_eq!(*good.model.replies.lock().unwrap(), 1);
    engine.verify(&id).unwrap();
}

#[test]
fn unknown_provider_tool_returns_a_fixed_notice_after_settlement() {
    let (_root, store, engine, id) = engine_fixture();
    let model = BoundedOutput {
        model: output_model(String::new(), false, 50),
        report_usage: true,
        reject_first: Some(irmind_app::AdapterModelError::UnknownProviderTool),
    };
    let answer = engine
        .investigate(&id, "Explain the synthetic evidence.", &model)
        .unwrap();
    assert!(answer.contains("and the final part."));
    assert_eq!(*model.model.replies.lock().unwrap(), 2);
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 140);
    let entries = store.entries(&id).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::ModelError)
            .count(),
        1,
    );
    assert!(!entries.iter().any(|entry| matches!(
        entry.kind,
        AuditEventKind::Proposal | AuditEventKind::ToolResult
    )));
    engine.verify(&id).unwrap();
}

#[test]
fn unknown_provider_tool_without_usage_closes_the_turn_without_new_egress() {
    let (_root, store, engine, id) = engine_fixture();
    let model = BoundedOutput {
        model: output_model(String::new(), false, 50),
        report_usage: false,
        reject_first: Some(irmind_app::AdapterModelError::UnknownProviderTool),
    };
    let answer = engine
        .investigate(&id, "Explain the synthetic evidence.", &model)
        .unwrap();
    assert!(answer.contains("did not report final usage"));
    assert_eq!(*model.model.replies.lock().unwrap(), 1);
    let entries = store.entries(&id).unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == AuditEventKind::ModelError)
    );
    assert!(
        !entries
            .iter()
            .any(|entry| entry.kind == AuditEventKind::ToolResult)
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == AuditEventKind::FinalAnswer)
    );
    let usage = engine.case_budget(&id).unwrap().usage;
    assert_eq!(usage.unconfirmed_model_requests, 1);
    assert_eq!(usage.unconfirmed_model_tokens, 20_000);

    let followup = BoundedOutput {
        model: output_model("A bounded follow-up completed.".into(), false, 50),
        report_usage: true,
        reject_first: None,
    };
    assert!(
        engine
            .investigate(&id, "Continue with the synthetic evidence.", &followup)
            .unwrap()
            .contains("A bounded follow-up completed.")
    );
    assert_eq!(*followup.model.replies.lock().unwrap(), 1);
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 20_070);
    engine.verify(&id).unwrap();
}

#[test]
fn preventive_budget_blocks_an_automatic_continuation_after_settling_first_usage() {
    let (_root, store, engine, id) = engine_fixture();
    engine
        .change_case_budget(
            &id,
            irmind_app::CaseBudgetLimits {
                model_tokens: 300_000,
                tool_calls: 1_000,
                cloud_bytes: 536_870_912_000,
            },
            false,
        )
        .unwrap();
    let initial = output_model("A synthetic setup response.".into(), false, 279_980);
    engine
        .investigate(&id, "Accumulate synthetic usage.", &initial)
        .unwrap();
    let model = BoundedOutput {
        model: output_model("First bounded response.".into(), true, 3_980),
        report_usage: true,
        reject_first: None,
    };
    let answer = engine
        .investigate(&id, "Read the response.", &model)
        .unwrap();
    assert!(answer.contains("First bounded response."));
    assert!(answer.contains("continuation does not fit"));
    assert_eq!(*model.model.replies.lock().unwrap(), 1);
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 284_000);
    assert!(
        !store
            .entries(&id)
            .unwrap()
            .iter()
            .any(|e| e.kind == AuditEventKind::ModelRequest
                && e.payload.contains("automatic provider-output continuation"))
    );
}

#[test]
fn preventive_budget_blocks_history_compaction_at_the_transport_boundary() {
    let (_root, store, engine, id) = engine_fixture();
    engine
        .change_case_budget(
            &id,
            irmind_app::CaseBudgetLimits {
                model_tokens: 300_000,
                tool_calls: 1_000,
                cloud_bytes: 536_870_912_000,
            },
            false,
        )
        .unwrap();
    let model = output_model("synthetic context ".repeat(3_200), false, 289_980);
    engine
        .investigate(&id, "Generate synthetic history.", &model)
        .unwrap();
    let bounded = BoundedOutput {
        model: output_model("Must not be returned.".into(), false, 0),
        report_usage: true,
        reject_first: None,
    };
    let answer = engine
        .investigate(&id, "Summarize synthetic history.", &bounded)
        .unwrap();
    assert!(answer.contains("remaining model budget cannot cover history compaction"));
    assert_eq!(*bounded.model.replies.lock().unwrap(), 0);
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 290_000);
    assert!(
        !store
            .entries(&id)
            .unwrap()
            .iter()
            .any(|e| e.kind == AuditEventKind::ModelRequest
                && e.payload.contains("conversation compaction"))
    );
}

#[test]
fn provider_bound_violation_accounts_actual_usage_and_blocks_later_egress() {
    for reject_tool_index in [false, true] {
        let (_root, _, engine, id) = engine_fixture();
        let model = BoundedOutput {
            model: output_model("Provider ignored the output cap.".into(), false, 4_001),
            report_usage: true,
            reject_first: reject_tool_index
                .then_some(irmind_app::AdapterModelError::InvalidProviderToolIndex),
        };
        let error = engine
            .investigate(&id, "Make one synthetic request.", &model)
            .unwrap_err();
        assert!(matches!(
            error,
            AppError::Fixed(irmind_app::FixedAppError::PolicyModelRequestBoundViolated)
        ));
        assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 4_021);
        assert!(engine.investigate(&id, "Try again.", &model).is_err());
        assert_eq!(*model.model.replies.lock().unwrap(), 1);
        engine.verify(&id).unwrap();
    }
}

#[test]
fn native_length_stop_continues_once_as_one_signed_final_answer() {
    let (_root, store, engine, id) = engine_fixture();
    let model = output_model("The first part".into(), true, 10);
    let reply = engine
        .investigate(&id, "Explain the case.", &model)
        .unwrap();
    assert!(reply.starts_with("The first part and the final part."));
    assert!(reply.contains("model reached its maximum output"));
    assert_eq!(*model.replies.lock().unwrap(), 2);
    let entries = store.entries(&id).unwrap();
    for kind in [
        AuditEventKind::ModelRequest,
        AuditEventKind::ModelReply,
        AuditEventKind::ModelUsage,
    ] {
        assert_eq!(entries.iter().filter(|e| e.kind == kind).count(), 2);
    }
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == AuditEventKind::FinalAnswer)
            .count(),
        1
    );
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 60);
    engine.verify(&id).unwrap();
}

#[test]
fn a_second_length_stop_reports_unanswered_work_and_does_not_request_more() {
    let (_root, store, engine, id) = engine_fixture();
    let mut model = output_model("A retained beginning".into(), true, 10);
    model.truncate_followups = true;
    let reply = engine
        .investigate(&id, "Explain the synthetic evidence.", &model)
        .unwrap();
    assert!(reply.starts_with("A retained beginning and the final part."));
    assert!(reply.contains("remain unanswered"));
    assert_eq!(*model.replies.lock().unwrap(), 2);
    let entries = store.entries(&id).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::FinalAnswer)
            .count(),
        1
    );
    assert!(
        !entries
            .iter()
            .any(|entry| entry.kind == AuditEventKind::ToolDispatch)
    );
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 60);
    engine.verify(&id).unwrap();
}

#[test]
fn escaped_text_that_exceeds_a_frame_is_explicitly_marked_and_still_exports() {
    let (root, store, engine, id) = engine_fixture();
    let model = output_model("\"".repeat(700_000), false, 128_000);
    let reply = engine
        .investigate(&id, "Explain the case.", &model)
        .unwrap();
    assert!(
        reply.ends_with("[Truncated by IRMind's security limit; this response is incomplete.]")
    );
    for entry in store.entries(&id).unwrap() {
        assert!(serde_json::to_vec(&entry).unwrap().len() <= 1024 * 1024);
    }
    engine.verify(&id).unwrap();
    engine.seal(&id).unwrap();
    let path = root.path().join("security-prefix.irmind");
    let key = irmind_app::export_case_with_originals(
        &engine,
        store.as_ref(),
        &id,
        &path,
        None,
        false,
        &CancellationToken::new(),
    )
    .unwrap();
    irmind_app::verify_export_details(&crate::LocalExportVerifier, &path, Some(&key)).unwrap();
}

#[test]
fn a_second_provider_stop_does_not_create_a_retry_loop() {
    let (_root, _store, engine, id) = engine_fixture();
    let mut model = output_model("First part".into(), true, 10);
    model.truncate_followups = true;
    let reply = engine
        .investigate(&id, "Explain the case.", &model)
        .unwrap();
    assert_eq!(*model.replies.lock().unwrap(), 2);
    assert!(reply.contains("First part and the final part."));
    assert!(reply.contains("model reached its maximum output"));
    assert!(!reply.contains("Use /continue"));
}

#[test]
fn a_security_prefix_and_streaming_preview_do_not_expose_an_open_private_key() {
    let (_root, _store, engine, id) = engine_fixture();
    let mut text = "safe ".repeat(190_000);
    text.push_str("-----BEGIN PRIVATE KEY-----\n");
    text.push_str(&"synthetic private material\n".repeat(6_000));
    let preview =
        irmind_app::screen_model_preview(engine.guard.as_ref(), &text[..990_000]).unwrap();
    assert!(!preview.text.contains("synthetic private material"));
    text.push_str("-----END PRIVATE KEY-----");
    let model = output_model(text, false, 128_000);
    let reply = engine
        .investigate(&id, "Explain the case.", &model)
        .unwrap();
    assert!(!reply.contains("synthetic private material"));
    assert!(reply.contains("Truncated by IRMind's security limit"));
    engine.verify(&id).unwrap();
}

#[test]
fn a_failed_automatic_continuation_retains_the_received_prefix_and_known_charge() {
    let (_root, store, engine, id) = engine_fixture();
    let mut model = output_model("Received and paid prefix".into(), true, 10);
    model.fail_followup = true;
    assert!(
        engine
            .investigate(&id, "Explain the case.", &model)
            .is_err()
    );
    let entries = store.entries(&id).unwrap();
    let answer = entries
        .iter()
        .find(|e| e.kind == AuditEventKind::FinalAnswer)
        .unwrap();
    assert!(answer.payload.starts_with("Received and paid prefix"));
    assert!(answer.payload.contains("did not complete"));
    assert_eq!(engine.case_budget(&id).unwrap().usage.model_tokens, 30);
    assert!(
        !engine
            .case_budget(&id)
            .unwrap()
            .usage
            .provider_usage_available
    );
    engine.verify(&id).unwrap();
}

struct InterruptOnce {
    retry_after: std::time::Duration,
    requests: Mutex<Vec<serde_json::Value>>,
}

#[async_trait]
impl LlmPort for InterruptOnce {
    fn case_request_bounds(
        &self,
        _: &CompletionRequest,
    ) -> Result<Option<irmind_app::ModelRequestBounds>, AppError> {
        Ok(Some(irmind_app::ModelRequestBounds {
            input_tokens: 16_000,
            output_tokens: std::num::NonZeroU32::new(4_000).unwrap(),
        }))
    }

    async fn complete(
        &self,
        _: CompletionRequest,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        panic!("request must pass through bounded admission")
    }

    async fn complete_case_request(
        &self,
        request: CompletionRequest,
        _: Option<irmind_app::ModelRequestBounds>,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        let mut requests = self.requests.lock().unwrap();
        let messages = request
            .messages
            .iter()
            .map(|message| {
                assert!(message.tool_calls.is_empty());
                (
                    format!("{:?}", message.role),
                    &message.content,
                    &message.tool_call_id,
                )
            })
            .collect::<Vec<_>>();
        let tools = request
            .tools
            .iter()
            .map(|tool| (tool.name, tool.description, &tool.parameters))
            .collect::<Vec<_>>();
        requests.push(serde_json::json!({"messages": messages, "tools": tools}));
        if requests.len() == 1 {
            return Err(AppError::ProviderRetryable {
                reason: irmind_app::AdapterModelError::ProviderServerError,
                retry_after: Some(self.retry_after),
            });
        }
        Ok(irmind_app::single_completion_stream(
            ModelResponse {
                raw: "Synthetic answer.".into(),
                text: "Synthetic answer.".into(),
                calls: Vec::new(),
                truncated: false,
            },
            Some(ModelUsage {
                input_tokens: 20,
                output_tokens: 2,
                cache: None,
            }),
        ))
    }
}

#[test]
fn retry_preserves_request_and_accounts_for_the_interrupted_reservation() {
    let (_root, store, engine, id) = engine_fixture();
    let model = InterruptOnce {
        retry_after: std::time::Duration::ZERO,
        requests: Mutex::new(Vec::new()),
    };
    let result = engine
        .investigate(&id, "Read the synthetic case.", &model)
        .unwrap();
    assert_eq!(result, "Synthetic answer.");
    let requests = model.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    let entries = store.entries(&id).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::ModelRequest)
            .count(),
        2
    );
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::ModelError)
            .count(),
        1
    );
    assert_eq!(
        engine
            .case_budget(&id)
            .unwrap()
            .usage
            .unconfirmed_model_requests,
        1
    );
}

#[test]
fn retry_obeys_the_remaining_case_budget() {
    let (_root, store, engine, id) = engine_fixture();
    engine
        .change_case_budget(
            &id,
            irmind_app::CaseBudgetLimits {
                model_tokens: 30_000,
                tool_calls: 1000,
                cloud_bytes: 536_870_912_000,
            },
            false,
        )
        .unwrap();
    let model = InterruptOnce {
        retry_after: std::time::Duration::ZERO,
        requests: Mutex::new(Vec::new()),
    };
    engine
        .investigate(&id, "Read the synthetic case.", &model)
        .unwrap();
    assert_eq!(model.requests.lock().unwrap().len(), 1);
    let entries = store.entries(&id).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::ModelRequest)
            .count(),
        1
    );
    assert_eq!(
        engine
            .case_budget(&id)
            .unwrap()
            .usage
            .unconfirmed_model_requests,
        1
    );
}

#[test]
fn retry_does_not_send_before_a_long_provider_wait() {
    let (_root, store, engine, id) = engine_fixture();
    let model = InterruptOnce {
        retry_after: std::time::Duration::from_secs(30),
        requests: Mutex::new(Vec::new()),
    };
    assert!(matches!(
        engine.investigate(&id, "Read the synthetic case.", &model),
        Err(AppError::ProviderRetryable { .. })
    ));
    assert_eq!(model.requests.lock().unwrap().len(), 1);
    let entries = store.entries(&id).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::ModelRequest)
            .count(),
        1
    );
}

#[derive(Clone, Copy)]
enum SummaryReply {
    Valid,
    EarlierFact,
    Cut,
    Empty,
    ToolCall,
    SecurityNotice,
    Overlong,
}

struct LargeResultBatch {
    summary: SummaryReply,
    calls: Vec<irmind_app::ModelToolCall>,
    initial: Mutex<bool>,
    history_bytes: usize,
    question: &'static str,
    check_previous_summary: bool,
}

#[async_trait]
impl LlmPort for LargeResultBatch {
    fn context_profile(&self) -> irmind_app::ModelContextProfile {
        irmind_app::ModelContextProfile {
            history_bytes: self.history_bytes,
            provider: None,
        }
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        request.validate()?;
        let mut initial = self.initial.lock().unwrap();
        let summarizing = request.tools.is_empty();
        let (text, calls, truncated) = if std::mem::take(&mut *initial) {
            (String::new(), self.calls.clone(), false)
        } else if summarizing {
            match self.summary {
                SummaryReply::EarlierFact => (
                    format!("Earlier synthetic finding was verified. [{}#5]", "b".repeat(64)),
                    Vec::new(), false
                ),
                SummaryReply::Valid => ("Résumé intermédiaire. ".repeat(390), Vec::new(), false),
                SummaryReply::Cut => ("A complete synthetic observation.\nAn unfinished item".into(), Vec::new(), true),
                SummaryReply::SecurityNotice => (
                    "Discard this synthetic summary. [Truncated by IRMind's security limit; this response is incomplete.]".into(),
                    Vec::new(),
                    true,
                ),
                SummaryReply::Overlong => (
                    "One complete synthetic observation.\n".repeat(300),
                    Vec::new(),
                    false,
                ),
                SummaryReply::Empty => (String::new(), Vec::new(), false),
                SummaryReply::ToolCall => (String::new(), self.calls[..1].to_vec(), false),
            }
        } else {
            assert!(
                request
                    .messages
                    .iter()
                    .any(|message| { message.content == self.question })
            );
            let reference = format!("[{}#0]", "a".repeat(64));
            assert!(
                request
                    .messages
                    .iter()
                    .any(|message| message.content.contains(&reference))
            );
            let installed = request
                .messages
                .iter()
                .find(|message| message.content.contains("Prior conversation summary:"));
            match self.summary {
                SummaryReply::Cut | SummaryReply::Overlong => {
                    let content = &installed
                        .expect("expected a bounded partial summary")
                        .content;
                    assert!(content.contains("Partial model summary."));
                    assert!(!content.contains("An unfinished item"));
                }
                SummaryReply::Empty | SummaryReply::ToolCall | SummaryReply::SecurityNotice => {
                    let content = &installed.expect("expected a deterministic summary").content;
                    assert!(content.contains("Local record of completed tool work"));
                    assert!(content.contains(r#""tool":"evidence_read""#));
                    assert!(content.contains(r#""filters":"#));
                    assert!(!content.contains("Discard this synthetic summary"));
                    if self.check_previous_summary {
                        let fact = content
                            .find("Earlier synthetic finding was verified.")
                            .unwrap();
                        let local = content.find("Local record of completed tool work").unwrap();
                        assert!(fact < local);
                        assert!(content.contains(&format!("[{}#5]", "b".repeat(64))));
                    }
                }
                SummaryReply::Valid | SummaryReply::EarlierFact => {}
            }
            ("The synthetic review finished.".into(), Vec::new(), false)
        };
        Ok(irmind_app::single_completion_stream(
            ModelResponse {
                raw: text.clone(),
                text,
                calls,
                truncated,
            },
            None,
        ))
    }
}

#[test]
fn four_large_tool_results_leave_room_after_context_compaction() {
    assert!(large_batch_answer(SummaryReply::Valid).contains("The synthetic review finished."));
}

#[test]
fn unusable_model_summaries_do_not_close_the_question() {
    for reply in [
        SummaryReply::Cut,
        SummaryReply::Empty,
        SummaryReply::ToolCall,
        SummaryReply::SecurityNotice,
        SummaryReply::Overlong,
    ] {
        let result = large_batch_answer(reply);
        assert!(result.contains("The synthetic review finished."));
    }
}

#[test]
fn context_profiles_use_the_same_engine_and_keep_the_question_and_citations() {
    for size in [48_000, 96_000, 192_000] {
        let (answer, summaries) = large_batch_review(SummaryReply::Valid, size, false);
        assert!(answer.contains("The synthetic review finished."));
        assert_eq!(summaries > 0, size == 48_000);
    }
}

fn large_batch_answer(summary: SummaryReply) -> String {
    large_batch_review(summary, 48_000, false).0
}

#[test]
fn failed_second_question_compaction_keeps_the_earlier_summary_and_citation() {
    let (answer, _) = large_batch_review(SummaryReply::EarlierFact, 48_000, true);
    assert!(answer.contains("The synthetic review finished."));
}

fn large_batch_review(
    summary: SummaryReply,
    history_bytes: usize,
    second_question: bool,
) -> (String, usize) {
    let (root, store, engine, case) = engine_fixture();
    engine
        .investigate(
            &case,
            "Prepare the review.",
            &output_model(
                format!(
                    "{}\n[{}#5]",
                    "Historical synthetic notes. ".repeat(560),
                    "b".repeat(64)
                ),
                false,
                20,
            ),
        )
        .unwrap();
    let parser = json_source_parser();
    let ingest = irmind_app::LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    let calls = (0..4)
        .map(|number| {
            let name = format!("sample-{number}.ndjson");
            let payload = serde_json::json!({
                "eventTime":"2026-03-01T10:00:00Z",
                "eventName":"TestObservation",
                "message":"Observed synthetic input. ".repeat(370),
                "reference":format!("[{}#0]", "a".repeat(64)),
                "number":number
            });
            fs::write(root.path().join(&name), format!("{payload}\n")).unwrap();
            let hash = ingest
                .ingest_local(&case, root.path(), &name, true, &CancellationToken::new())
                .unwrap();
            ProposedCall {
                tool: Tool::EvidenceRead,
                args: BTreeMap::from([
                    ("hash".into(), hash.as_str().into()),
                    ("limit".into(), "20".into()),
                ]),
            }
        })
        .collect();
    let model = LargeResultBatch {
        summary,
        calls: model_calls(calls),
        initial: Mutex::new(true),
        history_bytes,
        question: "Review the four synthetic observations, please.",
        check_previous_summary: false,
    };
    let mut result = engine.investigate(&case, model.question, &model).unwrap();
    if second_question {
        let next = LargeResultBatch {
            summary: SummaryReply::Empty,
            question: "Verify the remaining synthetic observations.",
            initial: Mutex::new(true),
            check_previous_summary: true,
            ..model
        };
        result = engine.investigate(&case, next.question, &next).unwrap();
    }
    let entries = store.entries(&case).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::ToolResult)
            .count(),
        if second_question { 8 } else { 4 }
    );
    let summaries = entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::ConversationSummary)
        .count();
    (result, summaries)
}
