use super::*;
use irmind_app::{AdapterPolicyError, EvidenceGraph, FixedAppError};
use irmind_domain::GraphQueryFilter;

struct RejectedGraph;

fn selected_file_limit() -> AppError {
    FixedAppError::AdapterPolicy(AdapterPolicyError::GraphQueryFileLimit).into()
}

impl EvidenceGraph for RejectedGraph {
    fn graph_version(&self) -> &'static str {
        "test"
    }
    fn graph_summary(&self, _: &CaseId) -> Result<String, AppError> {
        Ok(String::new())
    }
    fn timeline_filtered(
        &self,
        _: &CaseId,
        _: &GraphQueryFilter,
        _: usize,
    ) -> Result<Vec<irmind_app::TimelineEvent>, AppError> {
        Ok(Vec::new())
    }
    fn entity_lookup_filtered(
        &self,
        _: &CaseId,
        _: &GraphQueryFilter,
        _: &str,
        _: &str,
    ) -> Result<String, AppError> {
        Err(selected_file_limit())
    }
    fn neighbors_filtered(
        &self,
        _: &CaseId,
        _: &GraphQueryFilter,
        _: &str,
        _: &str,
        _: usize,
    ) -> Result<String, AppError> {
        Err(selected_file_limit())
    }
    fn entity_timeline_filtered(
        &self,
        _: &CaseId,
        _: &GraphQueryFilter,
        _: &str,
        _: &str,
        _: usize,
    ) -> Result<String, AppError> {
        Err(selected_file_limit())
    }
    fn graph_path_filtered(
        &self,
        _: &CaseId,
        _: &GraphQueryFilter,
        _: (&str, &str),
        _: (&str, &str),
    ) -> Result<String, AppError> {
        Err(selected_file_limit())
    }
    fn text_search_filtered(
        &self,
        _: &CaseId,
        _: &GraphQueryFilter,
        _: &str,
        _: usize,
    ) -> Result<String, AppError> {
        Err(selected_file_limit())
    }
    fn raw_record(&self, _: &CaseId, _: &str, _: usize) -> Result<String, AppError> {
        Err(AppError::InvalidChain(1))
    }
}

#[test]
fn local_partition_refusals_return_fixed_feedback_and_preserve_signed_history() {
    let (_temp, store, engine, case) =
        engine_fixture_with_graph(Arc::new(SystemClock), Some(Arc::new(RejectedGraph)));
    for (tool, args) in [
        (Tool::TextSearch, vec![("query", "synthetic term")]),
        (
            Tool::EntityLookup,
            vec![("kind", "ip"), ("value", "192.0.2.1")],
        ),
        (
            Tool::Neighbors,
            vec![("kind", "ip"), ("value", "192.0.2.1")],
        ),
        (
            Tool::EntityTimeline,
            vec![("kind", "ip"), ("value", "192.0.2.1")],
        ),
        (
            Tool::GraphPath,
            vec![
                ("from_kind", "ip"),
                ("from_value", "192.0.2.1"),
                ("to_kind", "ip"),
                ("to_value", "192.0.2.2"),
            ],
        ),
    ] {
        let name = tool.as_str();
        let model = ProtocolModel {
            tool: Some(ProposedCall {
                tool,
                args: args
                    .into_iter()
                    .map(|(key, value)| (key.into(), value.into()))
                    .collect(),
            }),
            ..Default::default()
        };
        let answer = engine
            .investigate(&case, "Review the synthetic evidence.", &model)
            .expect("continued model turn");
        assert!(answer.contains("graph is empty"));
        let requests = model.requests.lock().expect("model requests");
        assert_eq!(requests.len(), 2);
        let feedback = requests[1]
            .messages
            .iter()
            .find(|msg| msg.role == irmind_app::MessageRole::Tool)
            .expect("tool feedback");
        let receipt = format!(
            "{name} denied: the query selected too many Parquet files. Narrow the source or time range."
        );
        assert!(feedback.content.contains(&receipt), "{}", feedback.content);
        assert!(!feedback.content.contains("192.0.2.1"));
        assert!(
            store
                .entries(&case)
                .expect("audit entries")
                .iter()
                .any(|entry| entry.kind == AuditEventKind::Denied && entry.payload == receipt)
        );
        assert!(engine.verify(&case).expect("signed custody") > 0);
    }
}
