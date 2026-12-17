//! The export ends with Sigma, report and runtime admission proof sections.
use super::{AppError, CancellationToken, storage, storage_reason};
use irmind_app::v10_proofs::{V10ProofFamily, write_v10_object_section};
#[cfg(test)]
use std::io::Write;
use std::io::{Read, Seek, SeekFrom};
#[cfg(test)]
const EMPTY_RUNTIME_PROOFS: [u8; 8] = 0u64.to_be_bytes();

#[cfg(test)]
const FAMILIES: [V10ProofFamily; 2] = [V10ProofFamily::Sigma, V10ProofFamily::Report];

use super::{CaseId, LocalStore};
use irmind_app::v10_proofs::{
    V10ObjectSection, V10ProofDescriptor, read_v10_sigma_admission, read_v10_sigma_run,
    sigma_execution, sigma_pack_operation,
};
use irmind_app::{
    AuditLog as _, SignedEntry, SignedOperation, SkillReceiptVerifier, report_object_keys,
    report_publication, verify_report_history,
};
use irmind_domain::{AuditEventKind, ParquetArtifact};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
};

pub(super) fn write(
    store: &LocalStore,
    case: &CaseId,
    output: &mut File,
    cancel: &CancellationToken,
) -> Result<(), AppError> {
    let family = V10ProofFamily::Report;
    let mut objects = BTreeMap::new();
    let mut mcp = irmind_app::mcp::McpJournal::default();
    let mut hooks = irmind_app::hooks::HookJournal::default();
    let mut sources = BTreeSet::new();
    store.for_each_audit_entry(case, |entry| {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if entry.kind == AuditEventKind::SourceManifestV2 {
            let manifest = irmind_domain::SourceManifestV2::decode(&entry.payload)
                .map_err(|_| AppError::InvalidChain(entry.seq))?;
            sources.insert(manifest.source.sha256);
        }
        hooks.accept(&entry)?;
        mcp.accept(&entry, |source| {
            irmind_domain::EvidenceHash::parse(source).is_ok_and(|hash| sources.contains(&hash))
        })?;
        if entry.kind == AuditEventKind::ReportPublishedV1 {
            let receipt = report_publication(&entry)?;
            let mut descriptors = Vec::new();
            for (kind, hash) in report_object_keys(&receipt) {
                let descriptor = match objects.entry((kind, hash)) {
                    std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        let (descriptor, _) =
                            store.open_addressed_report_proof(case, kind, hash, cancel)?;
                        *entry.insert(descriptor)
                    }
                };
                descriptors.push(descriptor);
            }
            if irmind_app::v10_proofs::v10_proof_commitment(family, &descriptors)
                .map_err(|_| AppError::InvalidChain(entry.seq))?
                != receipt.proof_set
            {
                return Err(AppError::InvalidChain(entry.seq));
            }
        }
        Ok(())
    })?;
    let descriptors = objects.into_values().collect::<Vec<V10ProofDescriptor>>();
    write_v10_object_section(
        output,
        family,
        &descriptors,
        |descriptor| store.open_v10_case_object(case, family, descriptor, cancel),
        cancel,
    )?;
    let key = store.check_stored_case_format(case)?;
    let verifier = super::LocalVerifier {
        trusted: BTreeMap::new(),
    };
    let operations = if mcp.admissions().is_empty() && hooks.admissions().is_empty() {
        Vec::new()
    } else {
        store.global_operations()?
    };
    irmind_app::mcp::write_runtime_proofs(
        output,
        hooks.admissions(),
        mcp.admissions(),
        &operations,
        &verifier,
        &key,
        cancel,
    )
}

pub(super) struct ReportVerification<'a> {
    pub sigma_admissions: &'a BTreeMap<[u8; 32], SignedOperation>,
    pub title: &'a str,
    pub entries: &'a [SignedEntry],
    pub evidence: &'a BTreeSet<String>,
    pub skills: &'a SkillReceiptVerifier,
    pub offsets: &'a BTreeMap<String, u64>,
    pub mcp: &'a irmind_app::mcp::McpJournal,
    pub hooks: &'a irmind_app::hooks::HookJournal,
    pub verifier: &'a dyn irmind_app::Verifier,
    pub analyst: &'a [u8],
}

pub(super) fn verify(
    input: &mut File,
    context: &ReportVerification<'_>,
    streamed: Option<(
        &[irmind_app::v10_proofs::ReportPublishedV1],
        &mut irmind_app::ReportReplay<'_>,
    )>,
    cancel: &CancellationToken,
) -> Result<(), AppError> {
    let sigma = V10ObjectSection::scan(input, V10ProofFamily::Sigma, cancel)?;
    let section = V10ObjectSection::scan(input, V10ProofFamily::Report, cancel)?;
    let admissions = irmind_app::mcp::read_runtime_proofs(
        input,
        context.hooks.admissions(),
        context.mcp.admissions(),
        context.verifier,
        context.analyst,
        cancel,
    )?;
    context.mcp.verify_admissions(&admissions.mcp)?;
    context.hooks.verify_admissions(&admissions.hooks)?;
    if input.read(&mut [0]).map_err(storage)? != 0 {
        return Err(storage_reason("export has trailing bytes"));
    }
    let mut objects = input.try_clone().map_err(storage)?;
    let mut artifacts = input.try_clone().map_err(storage)?;
    verify_sigma(
        &mut objects,
        &sigma,
        context.entries,
        context.sigma_admissions,
        |artifact, rows, time, predicate| {
            let offset = *context
                .offsets
                .get(artifact.path())
                .ok_or(AppError::InvalidChain(0))?;
            super::parquet_frame::verify_v10_sigma_rows(
                &mut artifacts,
                offset,
                artifact,
                rows,
                time,
                predicate,
                cancel,
            )
        },
        cancel,
    )?;
    let mut report_objects = input.try_clone().map_err(storage)?;
    let read = |kind, hash| read_report_object(&section, &mut report_objects, (kind, hash), cancel);
    let verify_row = |artifact: &ParquetArtifact, row: irmind_app::v10_proofs::V10RowReference| {
        let offset = *context
            .offsets
            .get(artifact.path())
            .ok_or(AppError::InvalidChain(row.artifact.entry.sequence))?;
        crate::verify_v10_artifact_rows(&mut artifacts, offset, artifact, &[row], cancel)
    };
    let skills = Some((
        context.skills,
        &crate::TomlSkillCompiler as &dyn irmind_app::SkillCompiler,
    ));
    let referenced = if let Some((reports, replay)) = streamed {
        irmind_app::verify_streamed_reports(
            context.title,
            reports,
            context.evidence,
            skills,
            (read, replay),
            verify_row,
            cancel,
        )?
    } else {
        verify_report_history(
            context.title,
            context.entries,
            context.evidence,
            skills,
            (read, |kind, hash| {
                crate::sigma_pack::sigma_proof_read(
                    kind,
                    sigma.body(&mut objects, (kind, hash), cancel)?,
                )
            }),
            verify_row,
            cancel,
        )?
    };
    section.check_union(&referenced)
}

fn read_report_object(
    section: &V10ObjectSection,
    file: &mut File,
    key: (u8, [u8; 32]),
    cancel: &CancellationToken,
) -> Result<Vec<u8>, AppError> {
    // The cloned handles share a cursor. A proof read can occur while the
    // audit replay is buffered, so restore its underlying file position.
    let position = file.stream_position().map_err(storage)?;
    let result = section.body(file, key, cancel);
    file.seek(SeekFrom::Start(position)).map_err(storage)?;
    result
}

#[cfg(test)]
fn read_runtime_proof_count(input: &mut impl Read) -> Result<(), AppError> {
    let mut count = [0; 8];
    input.read_exact(&mut count).map_err(storage)?;
    // No runtime admission receipt can yet be referenced by a case.
    if count != EMPTY_RUNTIME_PROOFS {
        return Err(AppError::InvalidChain(0));
    }
    Ok(())
}

pub(super) type SigmaRowPredicate<'a> = dyn FnMut(
        irmind_app::v10_proofs::V10RowReference,
        &irmind_domain::CommonEventV1,
        &str,
    ) -> Result<(), AppError>
    + 'a;

#[path = "sigma_package_proofs.rs"]
mod package_proofs;

#[expect(
    clippy::too_many_lines,
    reason = "authenticate all referenced proof material in one bounded pass"
)]
pub(super) fn verify_sigma(
    objects: &mut (impl Read + Seek),
    section: &V10ObjectSection,
    entries: &[SignedEntry],
    operations: &BTreeMap<[u8; 32], SignedOperation>,
    mut verify_rows: impl FnMut(
        &ParquetArtifact,
        &[irmind_app::v10_proofs::V10RowReference],
        &std::ops::Range<i64>,
        Option<&mut SigmaRowPredicate<'_>>,
    ) -> Result<(), AppError>,
    cancel: &CancellationToken,
) -> Result<(), AppError> {
    irmind_app::v10_proofs::verify_sigma_case_admission_pairs(entries)?;
    #[cfg(not(feature = "sigma"))]
    {
        let _ = &mut verify_rows;
        if entries
            .iter()
            .any(|entry| entry.kind == AuditEventKind::SigmaRunV2)
        {
            return Err(AppError::Policy(
                "Sigma source-class verification requires a build with the Sigma evaluator".into(),
            ));
        }
    }
    let installations = package_proofs::collect(section, objects, operations, cancel)?;
    irmind_app::v10_proofs::sigma_remaining_work(entries)?;
    let mut referenced = BTreeSet::new();
    let mut admissions = BTreeSet::new();
    #[cfg(feature = "sigma")]
    let (deadline, mut units) = (
        std::time::Instant::now() + std::time::Duration::from_mins(1),
        4_000_000_000u64,
    );
    for entry in entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::SigmaRunV2)
    {
        let run = sigma_execution(entry)?;
        let operation = operations
            .get(&run.pack_admission)
            .ok_or(AppError::InvalidChain(entry.seq))?;
        let admission =
            sigma_pack_operation(operation)?.ok_or(AppError::InvalidChain(entry.seq))?;
        let pack = read_v10_sigma_admission(section, objects, &admission, &mut referenced, cancel)?;
        let materials = read_v10_sigma_run(section, objects, &run, &pack, &mut referenced, cancel)?;
        let table = crate::sigma_pack::field_table::ReviewedSigmaFieldTable::parse_for_evaluator(
            &materials.field_table,
            &run.evaluator,
        )?;
        if materials
            .compiled_rules
            .0
            .iter()
            .flat_map(|rule| &rule.variants)
            .any(|variant| *variant >= table.variants.len() as u64)
        {
            return Err(AppError::InvalidChain(entry.seq));
        }
        if run.admission_mode == irmind_app::v10_proofs::SigmaAdmissionMode::InstalledPackage {
            let idx = entries
                .binary_search_by_key(&run.checkpoint.sequence, |candidate| candidate.seq)
                .map_err(|_| AppError::InvalidChain(entry.seq))?;
            let manifest = admission.pack_manifest;
            let claim = irmind_app::v10_proofs::SigmaCaseRunAdmissionV1::verify_following_run(
                &entries[idx],
                &run,
                manifest,
            )?;
            package_proofs::verify(
                section,
                objects,
                &installations,
                claim
                    .installation
                    .ok_or(AppError::InvalidChain(entry.seq))?,
                manifest,
                &mut referenced,
                cancel,
            )?;
        }
        materials.verify_execution_scope(&run, operation, entries)?;
        #[cfg(feature = "sigma")]
        {
            units = verify_sigma_run(
                &run,
                &materials,
                &table,
                &pack,
                section,
                objects,
                entries,
                deadline,
                units,
                cancel,
                &mut verify_rows,
            )?;
        }
        admissions.insert(run.pack_admission);
    }
    if admissions.len() != operations.len() {
        return Err(AppError::InvalidChain(0));
    }
    section.check_union(&referenced)
}

#[cfg(feature = "sigma")]
#[expect(
    clippy::too_many_arguments,
    reason = "the verifier binds one run to the same bounded readers and authenticated prefix"
)]
fn verify_sigma_run(
    run: &irmind_app::v10_proofs::SigmaRunV2,
    materials: &irmind_app::v10_proofs::V10SigmaRunObjects,
    table: &crate::sigma_pack::field_table::ReviewedSigmaFieldTable,
    pack: &irmind_app::v10_proofs::SigmaPackManifestV1,
    section: &V10ObjectSection,
    objects: &mut (impl Read + Seek),
    entries: &[SignedEntry],
    deadline: std::time::Instant,
    units: u64,
    cancel: &CancellationToken,
    verify_rows: &mut impl FnMut(
        &ParquetArtifact,
        &[irmind_app::v10_proofs::V10RowReference],
        &std::ops::Range<i64>,
        Option<&mut SigmaRowPredicate<'_>>,
    ) -> Result<(), AppError>,
) -> Result<u64, AppError> {
    let time = run.start_utc_micros..run.end_utc_micros;
    let mut bodies = pack
        .0
        .iter()
        .map(|object| {
            Ok((
                object.rule.clone(),
                section.body(objects, (1, object.rule.sha256), cancel)?,
            ))
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    bodies.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let rules = bodies
        .iter()
        .map(|(key, body)| (key.clone(), body.as_slice()))
        .collect::<Vec<_>>();
    crate::sigma_pack::verify_class_plan(run, materials, table, entries, &rules, deadline, cancel)?;
    let mut check =
        crate::sigma_pack::SigmaMatchCheck::new(table, materials, &rules, deadline, units, cancel);
    materials.verify_case_rows(
        entries,
        run,
        |artifact, rows| {
            verify_rows(
                artifact,
                rows,
                &time,
                Some(&mut |row, common, original| check.check(artifact, row, common, original)),
            )
        },
        cancel,
    )?;
    check.finish()
}

#[cfg(test)]
pub(super) fn write_empty(
    output: &mut impl Write,
    cancel: &CancellationToken,
) -> Result<(), AppError> {
    for family in FAMILIES {
        write_v10_object_section(
            output,
            family,
            &[],
            |_| Err::<std::io::Empty, _>(AppError::InvalidChain(0)),
            cancel,
        )?;
    }
    output.write_all(&EMPTY_RUNTIME_PROOFS).map_err(storage)
}

#[cfg(test)]
pub(super) fn verify_empty(input: &mut impl Read) -> Result<(), AppError> {
    for _ in FAMILIES {
        let mut count = [0; 8];
        input.read_exact(&mut count).map_err(storage)?;
        if count != [0; 8] {
            return Err(AppError::InvalidChain(0));
        }
    }
    read_runtime_proof_count(input)?;
    if input.read(&mut [0]).map_err(storage)? != 0 {
        return Err(storage_reason("export has trailing bytes"));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::export_current::{ExportHeader, write_header};
    use super::*;
    use std::io::SeekFrom;

    #[test]
    fn export_v12_wire_matches_independent_header_and_count_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/development/v08-implementation-vectors/wire.json"
        ))
        .unwrap();
        let complete =
            hex::decode(vectors["case_export"]["empty_v12"]["hex"].as_str().unwrap()).unwrap();
        let json_start = irmind_app::case_format::EXPORT_MAGIC.len() + 8;
        let header_size =
            u64::from_be_bytes(complete[json_start - 8..json_start].try_into().unwrap());
        let expected = &complete[..json_start + usize::try_from(header_size).unwrap()];
        let header: ExportHeader = serde_json::from_slice(&expected[json_start..]).unwrap();
        let mut file = tempfile::tempfile().unwrap();
        write_header(&mut file, &header).unwrap();
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, expected);

        bytes.clear();
        let cancel = CancellationToken::new();
        write_empty(&mut bytes, &cancel).unwrap();
        assert_eq!(bytes, complete[complete.len() - 24..]);
        verify_empty(&mut bytes.as_slice()).unwrap();
        for index in [7, 15, 23] {
            bytes[index] = 1;
            assert!(verify_empty(&mut bytes.as_slice()).is_err());
            bytes[index] = 0;
        }
        assert!(verify_empty(&mut &bytes[..23]).is_err());
        bytes.push(0);
        assert!(verify_empty(&mut bytes.as_slice()).is_err());
    }
    #[test]
    fn v12_runtime_proofs_authenticate_hook_and_mcp_signed_vectors() {
        use irmind_app::mcp::{read_runtime_proofs, write_runtime_proofs};

        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/development/v08-implementation-vectors/wire.json"
        ))
        .unwrap();
        let vector =
            |value: &serde_json::Value| hex::decode(value["hex"].as_str().unwrap()).unwrap();
        let decode = |family: &str| -> SignedOperation {
            serde_json::from_slice(&vector(&vectors[family]["signed_operation"])).unwrap()
        };
        let hook = decode("hooks");
        let mcp = decode("mcp");
        let key = hook.public_key.clone();
        let hooks = BTreeSet::from([hook.hash]);
        let mcps = BTreeSet::from([mcp.hash]);
        let empty = BTreeSet::new();
        let verifier = super::super::LocalVerifier {
            trusted: BTreeMap::new(),
        };
        let cancel = CancellationToken::new();
        let operations = [mcp.clone(), hook.clone()];
        let write = |hooks: &BTreeSet<_>, mcps: &BTreeSet<_>| {
            let mut framed = Vec::new();
            write_runtime_proofs(
                &mut framed,
                hooks,
                mcps,
                &operations,
                &verifier,
                &key,
                &cancel,
            )
            .unwrap();
            framed
        };
        let hook_frame = write(&hooks, &empty);
        let mcp_frame = write(&empty, &mcps);
        let combined = write(&hooks, &mcps);
        assert!(
            vector(&vectors["case_export"]["reject_unreferenced_hook_admission"])
                .ends_with(&hook_frame)
        );
        assert!(
            vector(&vectors["case_export"]["reject_unreferenced_mcp_admission"])
                .ends_with(&mcp_frame)
        );
        assert_eq!(&combined[..8], &2u64.to_be_bytes());
        assert_eq!(&combined[8..hook_frame.len()], &hook_frame[8..]);
        assert_eq!(&combined[hook_frame.len()..], &mcp_frame[8..]);

        let read = |mut bytes: &[u8], analyst: &[u8]| {
            read_runtime_proofs(&mut bytes, &hooks, &mcps, &verifier, analyst, &cancel)
        };
        let admissions = read(&combined, &key).unwrap();
        assert_eq!(admissions.hooks[&hook.hash].tools, ["timeline"]);
        assert_eq!(
            admissions.mcp[&mcp.hash].body().tools[0].name,
            "inspect_row"
        );
        assert!(read(&combined, &[0; 32]).is_err());
        assert!(read(&combined[..combined.len() - 1], &key).is_err());
        let mut bad_order = 2u64.to_be_bytes().to_vec();
        bad_order.extend_from_slice(&mcp_frame[8..]);
        bad_order.extend_from_slice(&hook_frame[8..]);
        assert!(read(&bad_order, &key).is_err());

        let mut forged = hook;
        forged.sig[0] ^= 1;
        let bytes = serde_json::to_vec(&forged).unwrap();
        let mut bad_signature = combined[..41].to_vec();
        bad_signature.extend((bytes.len() as u64).to_be_bytes());
        bad_signature.extend(bytes);
        bad_signature.extend_from_slice(&mcp_frame[8..]);
        assert!(read(&bad_signature, &key).is_err());
    }
}
