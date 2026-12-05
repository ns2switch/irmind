#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use irmind_app::source_mapping::SourceRecordV1;
use irmind_app::{
    CancellationToken, SourceDecoder, SourceMapper,
    source_mapping::{MappingCatalog, MappingOutput, SourceFileInput, SourceMetadata},
};
use irmind_domain::{EventOutcome, SourceDiscriminator, SourceReferenceV1};
use irmind_mod_mapping_evtx::{
    DnsAnalyticalMapping, ForensicMapping, OperationsMapping, PowerShellMapping, SecurityMapping,
    SysmonMapping, SystemMapping,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Seek},
    path::{Path, PathBuf},
    sync::Arc,
};

fn files(folder: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut pending = vec![folder.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            let path = entry.path();
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file()
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("evtx"))
            {
                paths.push(path);
            }
        }
    }
    paths.sort_unstable();
    paths
}

fn forensic(channel: &str, provider: &str, id: &str) -> bool {
    match channel {
        "Security"
        | "Microsoft-Windows-TaskScheduler/Operational"
        | "Microsoft-Windows-WinRM/Operational"
        | "Microsoft-Windows-WinRM/Analytic"
        | "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
        | "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Admin"
        | "Microsoft-Windows-Sysmon/Operational"
        | "Directory Service"
        | "DNS Server"
        | "Microsoft-Windows-DNSServer/Audit"
        | "Microsoft-Windows-DNSServer/Analytical"
        | "Microsoft-Windows-GroupPolicy/Operational"
        | "Microsoft-Windows-Bits-Client/Operational"
        | "Microsoft-Windows-WMI-Activity/Operational" => true,
        "System" => match provider {
            "Service Control Manager" => matches!(id, "7036" | "7045"),
            "Microsoft-Windows-Kernel-Power" => id == "41",
            "Microsoft-Windows-Kernel-General" => matches!(id, "12" | "13"),
            "User32" | "USER32" => id == "1074",
            "EventLog" => matches!(id, "6005" | "6006" | "6008"),
            "Microsoft-Windows-Eventlog" => id == "104",
            _ => false,
        },
        "Windows PowerShell" | "Microsoft-Windows-PowerShell/Operational" => {
            matches!(id, "4103" | "4104" | "400" | "403" | "600")
        }
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" => {
            matches!(id, "21" | "22" | "23" | "24" | "25")
        }
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational" => id == "1149",
        "Microsoft-Windows-Windows Defender/Operational" => {
            matches!(id, "1116" | "1117" | "5001" | "5007")
        }
        "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall" => {
            matches!(id, "2004" | "2005" | "2006" | "2033")
        }
        _ => false,
    }
}

#[derive(Default)]
struct Counts {
    total: u64,
    before: [u64; 3],
    after: [u64; 3],
}

impl Counts {
    fn record(&mut self, before: &MappingOutput, after: &MappingOutput) {
        self.total += 1;
        for (counters, output) in [(&mut self.before, before), (&mut self.after, after)] {
            let event = &output.record().common;
            counters[0] += u64::from(event.event().categories().bits() != 0);
            counters[1] += u64::from(event.event().outcome() != EventOutcome::Unknown);
            counters[2] += u64::from(!event.observations().values().is_empty());
        }
    }
}

#[derive(Default)]
struct Measurement {
    total: Counts,
    scope: Counts,
    by_event: BTreeMap<(String, String, String), Counts>,
    newly_mapped: u64,
    exact: u64,
}

impl Measurement {
    fn record(&mut self, row: &SourceRecordV1, before: &MappingCatalog, after: &MappingCatalog) {
        let info = row.format().discriminators();
        let field = |key| info.get(&key).map_or("", String::as_str);
        let channel = field(SourceDiscriminator::Channel);
        let provider = field(SourceDiscriminator::Provider);
        let id = field(SourceDiscriminator::RecordType);
        let (old_id, old) = before.map(row).unwrap();
        let (new_id, new) = after.map(row).unwrap();
        self.total.record(&old, &new);
        self.by_event
            .entry((channel.into(), provider.into(), id.into()))
            .or_default()
            .record(&old, &new);
        if forensic(channel, provider, id) {
            self.scope.record(&old, &new);
        }
        if new_id
            .as_ref()
            .is_some_and(|v| matches!(v.id(), "mapping-evtx-operations" | "mapping-evtx-forensic"))
            && old_id != new_id
        {
            self.newly_mapped += 1;
            assert!(old_id.is_none());
        } else {
            assert_eq!(old_id, new_id);
            assert!(old == new);
        }
        let prior = &old.record().indexed;
        let next = &new.record().indexed;
        assert_eq!(old.record().common.origin(), new.record().common.origin());
        assert_eq!(prior.source_offset, next.source_offset);
        assert!(
            prior.record.text == next.record.text,
            "searchable original changed"
        );
        assert_eq!(prior.record.index, next.record.index);
        self.exact += 1;
    }
}

fn open_source(path: &Path) -> (File, [u8; 32]) {
    let mut file = File::open(path).unwrap();
    let hash = irmind_app::sha256_stream(&mut |emit| {
        let mut buffer = [0; 8192];
        loop {
            let count = file.read(&mut buffer).unwrap();
            if count == 0 {
                break;
            }
            emit(&buffer[..count]);
        }
    });
    file.rewind().unwrap();
    (file, hash)
}

fn coverage_catalogs(
    decoder: &Arc<dyn SourceDecoder>,
    follow_up: bool,
) -> (MappingCatalog, MappingCatalog) {
    let mut modules: Vec<Arc<dyn SourceMapper>> = vec![
        Arc::new(DnsAnalyticalMapping::new().unwrap()),
        Arc::new(PowerShellMapping::new().unwrap()),
        Arc::new(SysmonMapping::new().unwrap()),
        Arc::new(SystemMapping::new().unwrap()),
    ];
    for &id in SecurityMapping::EVENT_IDS {
        modules.push(Arc::new(SecurityMapping::new(id).unwrap()));
    }
    let operations = Arc::new(OperationsMapping::new().unwrap());
    if follow_up {
        modules.push(operations.clone());
    }
    let before = MappingCatalog::freeze(vec![decoder.clone()], modules.clone()).unwrap();
    if follow_up {
        modules.push(Arc::new(ForensicMapping::new().unwrap()));
    } else {
        modules.push(operations);
    }
    let after = MappingCatalog::freeze(vec![decoder.clone()], modules).unwrap();
    (before, after)
}

#[test]
#[ignore = "aggregate-only report for explicitly supplied, local EVTX files"]
fn measure_forensic_coverage() {
    let path = PathBuf::from(std::env::var_os("IRMIND_EVTX_LOCAL_CORPUS").unwrap());
    let helper = PathBuf::from(std::env::var_os("IRMIND_EVTX_HELPER_TEST").unwrap());
    let runtime = tempfile::tempdir().unwrap();
    let decoder: Arc<dyn SourceDecoder> = Arc::new(irmind_mod_parser_evtx::EvtxParser::new(
        &helper,
        runtime.path(),
    ));
    let follow_up = std::env::var_os("IRMIND_EVTX_MEASURE_FOLLOW_UP").is_some();
    let (before, after) = coverage_catalogs(&decoder, follow_up);
    let mut measurement = Measurement::default();
    let mut failed = 0;
    let mut rejected = 0;
    let paths = files(&path);
    for filename in &paths {
        let (mut file, hash) = open_source(filename);
        let reference = SourceReferenceV1::file("local.evtx").unwrap();
        let cancel = CancellationToken::new();
        let report = decoder.decode_local_file(
            SourceFileInput {
                metadata: SourceMetadata {
                    source: &reference,
                    evidence_hash: hash,
                    time_context: None,
                    cluster_context: None,
                    cancel: &cancel,
                },
                file: &mut file,
            },
            &mut |record| {
                record.inspect(|row| measurement.record(row, &before, &after));
                Ok(())
            },
        );
        match report {
            Ok(report) => rejected += report.rejected,
            Err(_) => failed += 1,
        }
    }
    let Measurement {
        total,
        scope,
        by_event,
        newly_mapped,
        exact,
    } = measurement;
    println!(
        "COUNTS {}",
        json!({"files":paths.len(),"failed":failed,"rejected":rejected,
        "exact":exact, "new_mapping_rows":newly_mapped,"total":[total.total, total.before, total.after],
        "forensic":[scope.total, scope.before, scope.after]})
    );
    let as_rows = by_event
        .iter()
        .map(|((channel, provider, id), counts)| {
            json!([
                channel,
                provider,
                id,
                counts.total,
                counts.before,
                counts.after
            ])
        })
        .collect::<Vec<_>>();
    println!("EVENT_COUNTS {}", json!(as_rows));
    assert_ne!(exact, 0);
    assert_eq!(failed, 0, "coverage requires complete file receipts");
}
