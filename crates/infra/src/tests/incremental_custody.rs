use super::*;

fn fixture() -> (tempfile::TempDir, Arc<LocalStore>, Engine<'static>, CaseId) {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(open_source_store(root.path()).unwrap());
    let signer = Arc::new(LocalSigner {
        key: SigningKey::from_bytes(&[61u8; 32]),
        actor: Actor::Analyst,
    });
    let engine = Engine::new(
        EnginePorts::new(
            store.clone(),
            store.clone(),
            store.clone(),
            store.clone(),
            CryptoPorts::new(
                signer.clone(),
                Arc::new(LocalVerifier::from_signer(signer.as_ref())),
            ),
            Arc::new(MandatoryGuard::new().unwrap()),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
    .unwrap()
    .with_large_case_pipeline(store.clone(), Arc::new(json_source_parser()));
    let case = engine
        .create_case("Incremental custody", "local evidence only")
        .unwrap();
    for index in 0..2 {
        let bytes =
            format!(r#"{{"eventTime":"2026-10-27T12:00:00Z","eventName":"Synthetic{index}"}}"#);
        ingest_synthetic(
            &engine,
            store.as_ref(),
            &case.id,
            bytes.as_bytes(),
            &format!("synthetic/{index}.json"),
        );
    }
    (root, store, engine, case.id)
}

#[test]
fn query_capture_cleanup_requires_authenticated_unsealed_case() {
    for sealed in [false, true] {
        let (_root, store, engine, id) = fixture();
        let queries = store.parquet.case_dir(&id).unwrap().join("queries");
        fs::create_dir(&queries).unwrap();
        let orphan = queries.join(format!("{}.sqc", "cd".repeat(32)));
        fs::write(&orphan, b"synthetic orphan").unwrap();
        if sealed {
            engine.seal(&id).unwrap();
        }
        let before = store.entries(&id).unwrap().len();
        engine
            .open_case_verified(&id, &CancellationToken::new())
            .unwrap();
        assert_eq!(orphan.exists(), sealed);
        assert_eq!(engine.orphan_cleanup_notice(&id).is_none(), sealed);
        assert_eq!(engine.verify(&id).unwrap(), before);
    }
    let (_root, store, engine, id) = fixture();
    let queries = store.parquet.case_dir(&id).unwrap().join("queries");
    fs::create_dir(&queries).unwrap();
    let orphan = queries.join(format!("{}.sqc", "cd".repeat(32)));
    fs::write(&orphan, b"synthetic orphan").unwrap();
    corrupt_old_entry(&store, &id);
    assert!(
        engine
            .open_case_verified(&id, &CancellationToken::new())
            .is_err()
    );
    assert!(orphan.exists());
    assert!(engine.orphan_cleanup_notice(&id).is_none());
}

fn corrupt_old_entry(store: &LocalStore, id: &CaseId) {
    let connection = store.db.lock().unwrap();
    connection
        .execute_batch("DROP TRIGGER audit_no_update")
        .unwrap();
    connection
        .execute(
            "UPDATE audit SET payload='altered' WHERE case_id=?1 AND seq=1",
            [id.as_str()],
        )
        .unwrap();
}

#[test]
fn reopening_a_case_rechecks_old_signed_entries() {
    let (_root, store, engine, id) = fixture();
    corrupt_old_entry(&store, &id);
    drop(engine);
    let signer = Arc::new(LocalSigner {
        key: SigningKey::from_bytes(&[61u8; 32]),
        actor: Actor::Analyst,
    });
    let reopened = Engine::new(
        EnginePorts::new(
            store.clone(),
            store.clone(),
            store.clone(),
            store,
            CryptoPorts::new(
                signer.clone(),
                Arc::new(LocalVerifier::from_signer(signer.as_ref())),
            ),
            Arc::new(MandatoryGuard::new().unwrap()),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
    .unwrap();
    assert!(matches!(
        reopened.open_case_verified(&id, &CancellationToken::new()),
        Err(AppError::InvalidChain(_))
    ));
}

#[test]
fn explicit_verify_rechecks_old_entries_and_invalidates_the_checkpoint() {
    let (_root, store, engine, id) = fixture();
    corrupt_old_entry(&store, &id);
    assert!(matches!(engine.verify(&id), Err(AppError::InvalidChain(_))));
    assert!(matches!(
        ingest_synthetic_result(
            &engine,
            store.as_ref(),
            &id,
            br#"{"eventName":"Third"}"#,
            "synthetic/third.json"
        ),
        Err(AppError::InvalidChain(_))
    ));
}

#[test]
fn streamed_views_match_the_authenticated_workspace_and_follow_a_new_head() {
    let (_root, store, engine, id) = fixture();
    let cancel = CancellationToken::new();
    let before = engine.inspect_streamed_case_views(&id, &cancel).unwrap();
    let evidence = store
        .entries(&id)
        .unwrap()
        .into_iter()
        .find_map(|entry| {
            irmind_domain::SourceManifestV1::decode_signed(entry.kind, &entry.payload)
                .ok()
                .flatten()
        })
        .unwrap();
    let finding = engine
        .add_finding(
            &id,
            irmind_app::FindingKind::Impact,
            "Synthetic impact",
            evidence.sha256.as_str(),
        )
        .unwrap();
    engine.confirm_finding(&id, &finding).unwrap();
    let mut limits = before.budget.allocated.unwrap();
    limits.tool_calls -= 1;
    assert!(engine.change_case_budget(&id, limits, false).unwrap());
    let workspace = engine.open_case_workspace(&id, &cancel).unwrap();
    let expected_budget = engine.case_budget(&id).unwrap();
    let after = engine.inspect_streamed_case_views(&id, &cancel).unwrap();

    assert_ne!(before.head, after.head);
    assert_eq!(after.head, workspace.audit.last().unwrap().hash);
    assert_eq!(after.count, store.entries(&id).unwrap().len());
    assert_eq!(after.approvals.len(), workspace.approvals.len());
    assert_eq!(after.findings.len(), 1);
    assert_eq!(after.findings[0].id, workspace.findings[0].id);
    assert!(after.findings[0].confirmed);
    assert_eq!(after.budget.allocated, Some(limits));
    assert_eq!(after.budget.allocated, expected_budget.allocated);
    assert_eq!(
        after.budget.usage.model_tokens,
        expected_budget.usage.model_tokens
    );

    corrupt_old_entry(&store, &id);
    assert!(matches!(
        engine.inspect_streamed_case_views(&id, &cancel),
        Err(AppError::InvalidChain(1))
    ));
}

#[test]
fn streamed_views_validate_the_same_sealed_snapshot_as_opening() {
    let (_root, store, engine, id) = fixture();
    engine.seal(&id).unwrap();
    let cancel = CancellationToken::new();
    let full = engine.open_case_workspace(&id, &cancel).unwrap();
    let streamed = engine.inspect_streamed_case_views(&id, &cancel).unwrap();
    assert_eq!(streamed.count, store.entries(&id).unwrap().len());
    assert_eq!(streamed.head, full.audit.last().unwrap().hash);

    let entry = full
        .audit
        .iter()
        .find(|row| row.kind == irmind_domain::AuditEventKind::SourceManifestV2)
        .unwrap();
    let connection = store.db.lock().unwrap();
    connection
        .execute_batch("DROP TRIGGER audit_no_update")
        .unwrap();
    connection
        .execute(
            "UPDATE audit SET evidence=?1 WHERE case_id=?2 AND seq=?3",
            rusqlite::params!["42".repeat(32), id.as_str(), entry.seq],
        )
        .unwrap();
    drop(connection);
    assert!(matches!(
        engine.inspect_streamed_case_views(&id, &cancel),
        Err(AppError::InvalidChain(seq)) if seq == entry.seq
    ));
}

#[test]
fn streamed_views_reject_a_modified_operation_inside_the_chain() {
    use irmind_app::CancelledOperation;

    let (_root, store, engine, id) = fixture();
    for operation in [
        CancelledOperation::Ingest,
        CancelledOperation::Investigation,
    ] {
        engine.record_cancellation(&id, operation).unwrap();
    }
    let cancel = CancellationToken::new();
    engine.inspect_streamed_case_views(&id, &cancel).unwrap();
    let connection = store.db.lock().unwrap();
    connection
        .execute_batch("DROP TRIGGER operational_audit_no_update")
        .unwrap();
    connection
        .execute(
            "UPDATE operational_audit SET operation='tampered' WHERE case_id=?1 AND seq=1",
            [id.as_str()],
        )
        .unwrap();
    drop(connection);
    assert!(matches!(
        engine.inspect_streamed_case_views(&id, &cancel),
        Err(AppError::InvalidChain(1))
    ));
}

#[test]
fn the_case_projection_must_match_the_authenticated_head() {
    let (_root, store, engine, id) = fixture();
    let cancel = CancellationToken::new();
    let before = engine.open_case_workspace(&id, &cancel).unwrap();
    let conn = store.db.lock().unwrap();
    conn.execute(
        "UPDATE cases SET scope=?1 WHERE id=?2",
        rusqlite::params!["Different synthetic scope", id.as_str()],
    )
    .unwrap();
    drop(conn);
    assert!(matches!(
        engine.open_case_workspace(&id, &cancel),
        Err(AppError::InvalidChain(_))
    ));
    assert!(matches!(
        engine.refresh_case_workspace(&id, &cancel),
        Err(AppError::InvalidChain(_))
    ));
    assert!(matches!(engine.verify(&id), Err(AppError::InvalidChain(_))));
    assert_eq!(before.case.scope, "local evidence only");
}

#[test]
fn the_seal_detects_a_missing_suffix_before_a_session_head_is_recorded() {
    let (_root, store, engine, id) = fixture();
    engine.seal(&id).unwrap();
    let seal = store.last_entry(&id).unwrap().unwrap();
    let conn = store.db.lock().unwrap();
    conn.execute_batch("DROP TRIGGER audit_no_delete").unwrap();
    conn.execute(
        "DELETE FROM audit WHERE case_id=?1 AND seq=?2",
        rusqlite::params![id.as_str(), seal.seq],
    )
    .unwrap();
    drop(conn);
    let cancel = CancellationToken::new();
    assert!(matches!(
        engine.open_case_workspace(&id, &cancel),
        Err(AppError::InvalidChain(_))
    ));
    assert!(matches!(engine.verify(&id), Err(AppError::InvalidChain(_))));
}

#[test]
fn workspace_kind_preflight_selects_fallback_before_reading_payloads() {
    let (_root, store, engine, id) = fixture();
    let count = store.entries(&id).unwrap().len();
    let mut visited = 0;
    assert_eq!(
        store
            .visit_workspace_entries(&id, &|_| false, &mut |_| {
                visited += 1;
                Ok(())
            })
            .unwrap(),
        None
    );
    assert_eq!(visited, 0);
    assert_eq!(engine.verify(&id).unwrap(), count);
}

#[test]
fn normal_open_retains_the_authoritative_head_and_latest_artifact_with_a_sparse_view() {
    use irmind_domain::AuditEventKind as Kind;

    for sealed in [false, true] {
        let (_root, store, engine, id) = fixture();
        engine
            .investigate(
                &id,
                "Inspect the synthetic case",
                &super::agent_loop::ProtocolModel::default(),
            )
            .unwrap();
        if sealed {
            engine.seal(&id).unwrap();
        }
        let cancel = CancellationToken::new();
        let whole = store.entries(&id).unwrap();
        let workspace = engine.open_case_workspace(&id, &cancel).unwrap();
        assert_eq!(workspace.case.sealed, sealed);
        assert!(workspace.audit.len() < whole.len());
        assert_eq!(
            workspace.audit.last().unwrap().hash,
            whole.last().unwrap().hash
        );
        let last_artifact = |entries: &[irmind_app::SignedEntry]| {
            entries
                .iter()
                .rfind(|entry| entry.kind == Kind::ParquetArtifactV3)
                .unwrap()
                .hash
        };
        assert_eq!(last_artifact(&workspace.audit), last_artifact(&whole));
        assert_eq!(
            workspace
                .audit
                .iter()
                .filter(|entry| entry.kind == Kind::SourceManifestV2)
                .count(),
            2
        );
        assert!(engine.open_case_verified(&id, &cancel).is_ok());
    }
}

#[test]
fn streamed_signature_inspection_rechecks_the_prefix_and_stops_on_cancellation() {
    let (_root, store, engine, id) = fixture();
    engine.seal(&id).unwrap();
    let expected = store.entries(&id).unwrap().len();
    assert_eq!(
        engine
            .inspect_streamed_audit_signatures(&id, &CancellationToken::new())
            .unwrap(),
        expected
    );
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        engine.inspect_streamed_audit_signatures(&id, &cancelled),
        Err(AppError::Cancelled)
    ));
    let connection = store.db.lock().unwrap();
    connection
        .execute_batch("DROP TRIGGER audit_no_update")
        .unwrap();
    connection
        .execute(
            "UPDATE audit SET payload='tampered' WHERE case_id=?1 AND seq=2",
            [id.as_str()],
        )
        .unwrap();
    drop(connection);
    assert!(matches!(
        engine.inspect_streamed_audit_signatures(&id, &CancellationToken::new()),
        Err(AppError::InvalidChain(2))
    ));
    let cancel = CancellationToken::new();
    assert!(matches!(
        engine.open_case_workspace(&id, &cancel),
        Err(AppError::InvalidChain(2))
    ));
    assert!(matches!(
        engine.verify_cancelable(&id, &cancel),
        Err(AppError::InvalidChain(2))
    ));
}

#[cfg(not(debug_assertions))]
mod volume;

#[test]
fn invalid_signature_is_rejected_by_open_and_explicit_verification() {
    let (_root, store, engine, id) = fixture();
    let connection = store.db.lock().unwrap();
    connection
        .execute_batch("DROP TRIGGER audit_no_update")
        .unwrap();
    connection
        .execute(
            "UPDATE audit SET sig=zeroblob(64) WHERE case_id=?1 AND seq=2",
            [id.as_str()],
        )
        .unwrap();
    drop(connection);
    let cancel = CancellationToken::new();
    assert!(matches!(
        engine.open_case_workspace(&id, &cancel),
        Err(AppError::InvalidChain(2))
    ));
    assert!(matches!(
        engine.verify_cancelable(&id, &cancel),
        Err(AppError::InvalidChain(2))
    ));
}

#[test]
fn removal_of_a_valid_suffix_cannot_roll_back_the_session_head() {
    let (_root, store, engine, id) = fixture();
    let cancel = CancellationToken::new();
    let budget = engine.case_budget(&id).unwrap().allocated.unwrap();
    let mut reduced = budget;
    reduced.tool_calls -= 1;
    assert!(engine.change_case_budget(&id, reduced, false).unwrap());
    let current = engine.refresh_case_workspace(&id, &cancel).unwrap();
    let head = current.audit.last().unwrap().seq;
    let connection = store.db.lock().unwrap();
    connection
        .execute_batch("DROP TRIGGER audit_no_delete")
        .unwrap();
    connection
        .execute(
            "DELETE FROM audit WHERE case_id=?1 AND seq=?2",
            rusqlite::params![id.as_str(), head],
        )
        .unwrap();
    drop(connection);
    assert!(
        matches!(engine.open_case_workspace(&id,&cancel), Err(AppError::InvalidChain(seq)) if seq==head)
    );
    assert!(
        matches!(engine.verify_cancelable(&id,&cancel), Err(AppError::InvalidChain(seq)) if seq==head)
    );
}
