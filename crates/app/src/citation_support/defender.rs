//! [Defender 1116 and 1117](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).
use super::CitationSupport;
use crate::EvtxFields;
use std::collections::BTreeSet;

const PROVIDER: &str = "Microsoft-Windows-Windows Defender";
const CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";

pub(super) struct DefenderClaim<'a> {
    detection: uuid::Uuid,
    threat: &'a str,
    kind: ClaimKind<'a>,
}

#[derive(Clone, Copy)]
enum ClaimKind<'a> {
    Detection(Option<&'a str>),
    Quarantine,
    DetectionAndQuarantine,
}

impl<'a> DefenderClaim<'a> {
    pub(super) fn parse(text: &'a str) -> Option<Self> {
        let text = text
            .strip_prefix("Defender detection ")?
            .strip_suffix('.')?;
        let (id, rest) = text.split_once(" for ")?;
        let (threat, kind) =
            if let Some(threat) = rest.strip_suffix(" was detected and quarantined") {
                (threat, ClaimKind::DetectionAndQuarantine)
            } else if let Some(threat) = rest.strip_suffix(" was successfully quarantined") {
                (threat, ClaimKind::Quarantine)
            } else if let Some((threat, path)) = rest.split_once(" was observed at ") {
                if path.is_empty() || path.trim() != path || path.chars().any(char::is_control) {
                    return None;
                }
                (threat, ClaimKind::Detection(Some(path)))
            } else {
                (
                    rest.strip_suffix(" was observed")?,
                    ClaimKind::Detection(None),
                )
            };
        if threat.is_empty() || threat.trim() != threat || threat.chars().any(char::is_control) {
            return None;
        }
        Some(Self {
            detection: guid(id)?,
            threat,
            kind,
        })
    }

    pub(super) fn joined(&self) -> bool {
        matches!(self.kind, ClaimKind::DetectionAndQuarantine)
    }

    pub(super) fn check(&self, evidence: &EvtxFields) -> CitationSupport {
        self.observation(evidence)
            .map_or_else(|status| status, |_| CitationSupport::Supported)
    }

    fn observation<'e>(
        &self,
        evidence: &'e EvtxFields,
    ) -> Result<Option<(&'e str, u16)>, CitationSupport> {
        use CitationSupport::{NotCheckable, Unsupported};
        let provider = evidence.provider().ok_or(NotCheckable)?;
        let channel = evidence.channel().ok_or(NotCheckable)?;
        let id = evidence.event_id().ok_or(NotCheckable)?;
        if provider != PROVIDER || channel != CHANNEL || !matches!(id, 1116 | 1117) {
            return Err(Unsupported);
        }
        let expected = match self.kind {
            ClaimKind::Detection(_) => Some(1116),
            ClaimKind::Quarantine => Some(1117),
            ClaimKind::DetectionAndQuarantine => None,
        };
        if expected.is_some_and(|expected| id != expected) {
            return Err(Unsupported);
        }
        let detection = evidence
            .data_string("Detection ID")
            .and_then(guid)
            .ok_or(NotCheckable)?;
        let threat = evidence.data_string("Threat Name").ok_or(NotCheckable)?;
        if detection != self.detection || !threat.eq_ignore_ascii_case(self.threat) {
            return Err(Unsupported);
        }
        if let ClaimKind::Detection(Some(path)) = self.kind {
            let raw = evidence.data_string("Path").ok_or(NotCheckable)?;
            let exact = raw.strip_prefix("file:_").unwrap_or(raw);
            if raw.contains([';', '\r', '\n']) {
                return Err(NotCheckable);
            }
            if !exact.eq_ignore_ascii_case(path) {
                return Err(Unsupported);
            }
        }
        if id == 1117 {
            let action = evidence.data_string("Action Name").ok_or(NotCheckable)?;
            let result = evidence.data_string("Error Code").ok_or(NotCheckable)?;
            if !action.eq_ignore_ascii_case("Quarantine")
                || !matches!(result, "0" | "0x0" | "0x00000000")
            {
                return Err(Unsupported);
            }
        }
        if self.joined() {
            let computer = evidence
                .computer()
                .filter(|computer| !computer.trim().is_empty())
                .ok_or(NotCheckable)?;
            Ok(Some((computer, id)))
        } else {
            Ok(None)
        }
    }
}

fn guid(text: &str) -> Option<uuid::Uuid> {
    let digits = text
        .strip_prefix('{')
        .and_then(|text| text.strip_suffix('}'))
        .unwrap_or(text);
    (digits.len() == 36)
        .then(|| uuid::Uuid::try_parse(digits).ok())
        .flatten()
}

#[derive(Default)]
pub(super) struct DefenderJoin {
    detections: BTreeSet<String>,
    actions: BTreeSet<String>,
}

impl DefenderJoin {
    pub(super) fn add(
        &mut self,
        claim: &DefenderClaim<'_>,
        evidence: &EvtxFields,
    ) -> CitationSupport {
        match claim.observation(evidence) {
            Ok(Some((computer, 1116))) => {
                self.detections.insert(computer.to_ascii_lowercase());
            }
            Ok(Some((computer, 1117))) => {
                self.actions.insert(computer.to_ascii_lowercase());
            }
            Ok(_) => return CitationSupport::NotCheckable,
            Err(status) => return status,
        }
        CitationSupport::Unsupported
    }

    pub(super) fn supported(&self) -> bool {
        !self.detections.is_disjoint(&self.actions)
    }
}
