use super::{CitationSupport, SECURITY_PROVIDER, nanoseconds, precision_nanoseconds, text_field};
use crate::{EvtxFields, dispatch::StructuredRecord};
use irmind_domain::IndexedTime;
use std::net::IpAddr;

pub(super) struct AuthenticationClaim<'a> {
    account: &'a str,
    source: IpAddr,
    timestamp: IndexedTime,
    precision: i128,
    kind: AuthenticationKind,
}

#[derive(Clone, Copy)]
enum AuthenticationKind {
    Windows(u16),
    SshPassword,
}

impl<'a> AuthenticationClaim<'a> {
    pub(super) fn parse(text: &'a str) -> Option<Self> {
        let text = text.trim().strip_suffix('.')?;
        let (account, source) = text.split_once(" from ")?;
        let (source, time) = source.split_once(" at ")?;
        let (account, kind) = if let Some(logon) = account.strip_prefix("Windows account ") {
            let (account, logon) = logon.split_once(" logged on with type ")?;
            let value = logon.parse::<u16>().ok()?;
            if value.to_string() != logon {
                return None;
            }
            (account, AuthenticationKind::Windows(value))
        } else {
            let account = account
                .strip_prefix("SSH password authentication for ")?
                .strip_suffix(" succeeded")?;
            (account, AuthenticationKind::SshPassword)
        };
        if account.is_empty()
            || account.len() > super::MAX_ACCOUNT_BYTES
            || account
                .chars()
                .any(|c| !c.is_alphanumeric() && !"_.-\\@$".contains(c))
        {
            return None;
        }
        Some(Self {
            account,
            source: source.parse().ok()?,
            timestamp: IndexedTime::from_rfc3339(time, false).ok()?,
            precision: precision_nanoseconds(time)?,
            kind,
        })
    }

    pub(super) fn check_windows(&self, evidence: &EvtxFields) -> CitationSupport {
        let AuthenticationKind::Windows(logon_type) = self.kind else {
            return CitationSupport::Unsupported;
        };
        let Some((channel, provider, event_id)) = evidence
            .channel()
            .zip(evidence.provider())
            .zip(evidence.event_id())
            .map(|((channel, provider), event_id)| (channel, provider, event_id))
        else {
            return CitationSupport::NotCheckable;
        };
        if (channel, provider, event_id) != ("Security", SECURITY_PROVIDER, 4624) {
            return CitationSupport::Unsupported;
        }
        let Some(account) = evidence.data_string("TargetUserName") else {
            return CitationSupport::NotCheckable;
        };
        let Some(ty) = evidence.data_u16("LogonType") else {
            return CitationSupport::NotCheckable;
        };
        self.check_coordinates(
            account.eq_ignore_ascii_case(self.account) && ty == logon_type,
            evidence
                .data_string("IpAddress")
                .and_then(|ip| ip.parse().ok()),
            evidence.time(),
            evidence.timestamp_text().and_then(precision_nanoseconds),
        )
    }

    pub(super) fn check_ssh(&self, evidence: &SshEvidence) -> CitationSupport {
        if !matches!(self.kind, AuthenticationKind::SshPassword) {
            return CitationSupport::Unsupported;
        }
        self.check_coordinates(
            evidence.accepted && evidence.password && evidence.account == self.account,
            Some(evidence.source),
            Some(evidence.timestamp),
            Some(evidence.precision),
        )
    }

    fn check_coordinates(
        &self,
        matches: bool,
        source: Option<IpAddr>,
        timestamp: Option<IndexedTime>,
        precision: Option<i128>,
    ) -> CitationSupport {
        let Some((source, timestamp)) = source.zip(timestamp) else {
            return CitationSupport::NotCheckable;
        };
        if timestamp.inferred() || precision.is_none_or(|value| value > self.precision) {
            return CitationSupport::NotCheckable;
        }
        if matches
            && source == self.source
            && nanoseconds(timestamp).div_euclid(self.precision)
                == nanoseconds(self.timestamp).div_euclid(self.precision)
        {
            CitationSupport::Supported
        } else {
            CitationSupport::Unsupported
        }
    }
}

/// Authenticated SSH decoder fields used in citation review.
#[doc(hidden)]
pub struct SshEvidence {
    account: String,
    source: IpAddr,
    timestamp: IndexedTime,
    precision: i128,
    accepted: bool,
    password: bool,
}

impl SshEvidence {
    pub(super) fn parse(row: &StructuredRecord, timestamp: IndexedTime) -> Option<Self> {
        let attrs = super::field(row, "attributes")?;
        let syslog = super::field(attrs, "syslog")?;
        let time = text_field(syslog, "timestamp")?;
        if text_field(syslog, "appname")? != "sshd"
            || timestamp.inferred()
            || IndexedTime::from_rfc3339(time, false).ok()?.instant() != timestamp.instant()
        {
            return None;
        }
        let sshd = super::field(attrs, "sshd")?;
        let verb = text_field(sshd, "verb")?;
        if !matches!(verb, "Accepted" | "Failed") {
            return None;
        }
        Some(Self {
            account: text_field(sshd, "user")?.to_owned(),
            source: text_field(sshd, "from")?.parse().ok()?,
            timestamp,
            precision: precision_nanoseconds(time)?,
            accepted: verb == "Accepted",
            password: text_field(sshd, "method")? == "password",
        })
    }
}
