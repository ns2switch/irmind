//! Windows audit subcategory GUIDs, table V1.
//! [Pinned Windows SDK header](https://github.com/microsoft/win32metadata/blob/c16762d41f1bd641ff8c4389ebf16ee50747129f/generation/WinSDK/RecompiledIdlHeaders/um/NTSecAPI.h)
//! and [event 4719](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4719).

const SUBCATEGORIES: &[(&str, &str, &str)] = &[
    (
        "0cce9210-69ae-11d9-bed3-505054503030",
        "Audit_System_SecurityStateChange",
        "Security State Change",
    ),
    (
        "0cce9211-69ae-11d9-bed3-505054503030",
        "Audit_System_SecuritySubsystemExtension",
        "Security System Extension",
    ),
    (
        "0cce9212-69ae-11d9-bed3-505054503030",
        "Audit_System_Integrity",
        "System Integrity",
    ),
    (
        "0cce9213-69ae-11d9-bed3-505054503030",
        "Audit_System_IPSecDriverEvents",
        "IPsec Driver",
    ),
    (
        "0cce9214-69ae-11d9-bed3-505054503030",
        "Audit_System_Others",
        "Other System Events",
    ),
    (
        "0cce9215-69ae-11d9-bed3-505054503030",
        "Audit_Logon_Logon",
        "Logon",
    ),
    (
        "0cce9216-69ae-11d9-bed3-505054503030",
        "Audit_Logon_Logoff",
        "Logoff",
    ),
    (
        "0cce9217-69ae-11d9-bed3-505054503030",
        "Audit_Logon_AccountLockout",
        "Account Lockout",
    ),
    (
        "0cce9218-69ae-11d9-bed3-505054503030",
        "Audit_Logon_IPSecMainMode",
        "IPSec Main Mode",
    ),
    (
        "0cce9219-69ae-11d9-bed3-505054503030",
        "Audit_Logon_IPSecQuickMode",
        "IPSec Quick Mode",
    ),
    (
        "0cce921a-69ae-11d9-bed3-505054503030",
        "Audit_Logon_IPSecUserMode",
        "IPsec Extended Mode",
    ),
    (
        "0cce921b-69ae-11d9-bed3-505054503030",
        "Audit_Logon_SpecialLogon",
        "Special Logon",
    ),
    (
        "0cce921c-69ae-11d9-bed3-505054503030",
        "Audit_Logon_Others",
        "Other Logon/Logoff Events",
    ),
    (
        "0cce921d-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_FileSystem",
        "File System",
    ),
    (
        "0cce921e-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_Registry",
        "Registry",
    ),
    (
        "0cce921f-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_Kernel",
        "Kernel Object",
    ),
    (
        "0cce9220-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_Sam",
        "SAM",
    ),
    (
        "0cce9221-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_CertificationServices",
        "Certification Services",
    ),
    (
        "0cce9222-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_ApplicationGenerated",
        "Application Generated",
    ),
    (
        "0cce9223-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_Handle",
        "Handle Manipulation",
    ),
    (
        "0cce9224-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_Share",
        "File Share",
    ),
    (
        "0cce9225-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_FirewallPacketDrops",
        "Filtering Platform Packet Drop",
    ),
    (
        "0cce9226-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_FirewallConnection",
        "Filtering Platform Connection",
    ),
    (
        "0cce9227-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_Other",
        "Other Object Access Events",
    ),
    (
        "0cce9228-69ae-11d9-bed3-505054503030",
        "Audit_PrivilegeUse_Sensitive",
        "Sensitive Privilege Use",
    ),
    (
        "0cce9229-69ae-11d9-bed3-505054503030",
        "Audit_PrivilegeUse_NonSensitive",
        "Non-Sensitive Privilege Use",
    ),
    (
        "0cce922a-69ae-11d9-bed3-505054503030",
        "Audit_PrivilegeUse_Others",
        "Other Privilege Use Events",
    ),
    (
        "0cce922b-69ae-11d9-bed3-505054503030",
        "Audit_DetailedTracking_ProcessCreation",
        "Process Creation",
    ),
    (
        "0cce922c-69ae-11d9-bed3-505054503030",
        "Audit_DetailedTracking_ProcessTermination",
        "Process Termination",
    ),
    (
        "0cce922d-69ae-11d9-bed3-505054503030",
        "Audit_DetailedTracking_DpapiActivity",
        "DPAPI Activity",
    ),
    (
        "0cce922e-69ae-11d9-bed3-505054503030",
        "Audit_DetailedTracking_RpcCall",
        "RPC Events",
    ),
    (
        "0cce922f-69ae-11d9-bed3-505054503030",
        "Audit_PolicyChange_AuditPolicy",
        "Audit Policy Change",
    ),
    (
        "0cce9230-69ae-11d9-bed3-505054503030",
        "Audit_PolicyChange_AuthenticationPolicy",
        "Authentication Policy Change",
    ),
    (
        "0cce9231-69ae-11d9-bed3-505054503030",
        "Audit_PolicyChange_AuthorizationPolicy",
        "Authorization Policy Change",
    ),
    (
        "0cce9232-69ae-11d9-bed3-505054503030",
        "Audit_PolicyChange_MpsscvRulePolicy",
        "MPSSVC Rule-Level Policy Change",
    ),
    (
        "0cce9233-69ae-11d9-bed3-505054503030",
        "Audit_PolicyChange_WfpIPSecPolicy",
        "Filtering Platform Policy Change",
    ),
    (
        "0cce9234-69ae-11d9-bed3-505054503030",
        "Audit_PolicyChange_Others",
        "Other Policy Change Events",
    ),
    (
        "0cce9235-69ae-11d9-bed3-505054503030",
        "Audit_AccountManagement_UserAccount",
        "User Account Management",
    ),
    (
        "0cce9236-69ae-11d9-bed3-505054503030",
        "Audit_AccountManagement_ComputerAccount",
        "Computer Account Management",
    ),
    (
        "0cce9237-69ae-11d9-bed3-505054503030",
        "Audit_AccountManagement_SecurityGroup",
        "Security Group Management",
    ),
    (
        "0cce9238-69ae-11d9-bed3-505054503030",
        "Audit_AccountManagement_DistributionGroup",
        "Distribution Group Management",
    ),
    (
        "0cce9239-69ae-11d9-bed3-505054503030",
        "Audit_AccountManagement_ApplicationGroup",
        "Application Group Management",
    ),
    (
        "0cce923a-69ae-11d9-bed3-505054503030",
        "Audit_AccountManagement_Others",
        "Other Account Management Events",
    ),
    (
        "0cce923b-69ae-11d9-bed3-505054503030",
        "Audit_DSAccess_DSAccess",
        "Directory Service Access",
    ),
    (
        "0cce923c-69ae-11d9-bed3-505054503030",
        "Audit_DsAccess_AdAuditChanges",
        "Directory Service Changes",
    ),
    (
        "0cce923d-69ae-11d9-bed3-505054503030",
        "Audit_Ds_Replication",
        "Directory Service Replication",
    ),
    (
        "0cce923e-69ae-11d9-bed3-505054503030",
        "Audit_Ds_DetailedReplication",
        "Detailed Directory Service Replication",
    ),
    (
        "0cce923f-69ae-11d9-bed3-505054503030",
        "Audit_AccountLogon_CredentialValidation",
        "Credential Validation",
    ),
    (
        "0cce9240-69ae-11d9-bed3-505054503030",
        "Audit_AccountLogon_Kerberos",
        "Kerberos Service Ticket Operations",
    ),
    (
        "0cce9241-69ae-11d9-bed3-505054503030",
        "Audit_AccountLogon_Others",
        "Other Account Logon Events",
    ),
    (
        "0cce9242-69ae-11d9-bed3-505054503030",
        "Audit_AccountLogon_KerbCredentialValidation",
        "Kerberos Authentication Service",
    ),
    (
        "0cce9243-69ae-11d9-bed3-505054503030",
        "Audit_Logon_NPS",
        "Network Policy Server",
    ),
    (
        "0cce9244-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_DetailedFileShare",
        "Detailed File Share",
    ),
    (
        "0cce9245-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_RemovableStorage",
        "Removable Storage",
    ),
    (
        "0cce9246-69ae-11d9-bed3-505054503030",
        "Audit_ObjectAccess_CbacStaging",
        "Central Access Policy Staging",
    ),
    (
        "0cce9247-69ae-11d9-bed3-505054503030",
        "Audit_Logon_Claims",
        "User / Device Claims",
    ),
    (
        "0cce9248-69ae-11d9-bed3-505054503030",
        "Audit_DetailedTracking_PnpActivity",
        "Plug and Play Events",
    ),
    (
        "0cce9249-69ae-11d9-bed3-505054503030",
        "Audit_Logon_Groups",
        "Group Membership",
    ),
    (
        "0cce924a-69ae-11d9-bed3-505054503030",
        "Audit_DetailedTracking_TokenRightAdjusted",
        "Token Right Adjusted Events",
    ),
    (
        "0cce924b-69ae-11d9-bed3-505054503030",
        "Audit_Logon_AccessRights",
        "Access Rights",
    ),
];

use super::{CitationSupport, EvtxFields, MAX_CLAIM_BYTES, SECURITY_PROVIDER};

// Security-Auditing event 4719. The message IDs denote configuration changes.
const CHANGES: &[(&str, &str, &str)] = &[
    (
        "%%8448",
        "success removed",
        "auditoría de éxitos desactivada",
    ),
    ("%%8449", "success added", "auditoría de éxitos activada"),
    (
        "%%8450",
        "failure removed",
        "auditoría de errores desactivada",
    ),
    ("%%8451", "failure added", "auditoría de errores activada"),
];

pub(super) struct AuditPolicyChangeClaim<'a> {
    subcategory: &'a str,
    change: Option<&'static str>,
}

impl<'a> AuditPolicyChangeClaim<'a> {
    pub(super) fn parse(text: &'a str) -> Option<Self> {
        if text.len() > MAX_CLAIM_BYTES || text.chars().any(char::is_control) {
            return None;
        }
        let text = text.trim().strip_suffix('.')?;
        let (body, separator) = if let Some(body) = text.strip_prefix("Audit subcategory ") {
            (body, " recorded ")
        } else {
            (
                text.strip_prefix("La subcategoría de auditoría ")?,
                " registró ",
            )
        };
        let (subcategory, change) = if let Some((subcategory, change)) = body.split_once(separator)
        {
            let code = CHANGES
                .iter()
                .find(|&(code, english, spanish)| {
                    [code, english, spanish]
                        .iter()
                        .any(|label| change.eq_ignore_ascii_case(label))
                })?
                .0;
            (subcategory, Some(code))
        } else {
            (body, None)
        };
        Some(Self {
            subcategory,
            change,
        })
    }

    pub(super) fn check(&self, fields: &EvtxFields) -> CitationSupport {
        let Some((channel, provider, event_id)) = fields
            .channel()
            .zip(fields.provider())
            .zip(fields.event_id())
            .map(|((channel, provider), id)| (channel, provider, id))
        else {
            return CitationSupport::NotCheckable;
        };
        if (channel, provider, event_id) != ("Security", SECURITY_PROVIDER, 4719) {
            return CitationSupport::Unsupported;
        }
        let Some((guid, changes)) = fields
            .data_string("SubcategoryGuid")
            .zip(fields.data_string("AuditPolicyChanges"))
        else {
            return CitationSupport::NotCheckable;
        };
        let Some(&(canonical, constant, label)) = SUBCATEGORIES
            .iter()
            .find(|(canonical, _, _)| guid_value(guid).eq_ignore_ascii_case(canonical))
        else {
            return CitationSupport::NotCheckable;
        };
        let mut codes = std::collections::BTreeSet::new();
        for change in changes.split(',').map(str::trim) {
            if !CHANGES.iter().any(|(code, _, _)| *code == change) || !codes.insert(change) {
                return CitationSupport::NotCheckable;
            }
        }
        let same_subcategory = self.subcategory.eq_ignore_ascii_case(constant)
            || self.subcategory.eq_ignore_ascii_case(label)
            || guid_value(self.subcategory).eq_ignore_ascii_case(canonical);
        let contradictory = [("%%8448", "%%8449"), ("%%8450", "%%8451")]
            .into_iter()
            .any(|(removed, added)| codes.contains(removed) && codes.contains(added));
        if contradictory {
            return CitationSupport::NotCheckable;
        }
        if same_subcategory && self.change.is_none_or(|change| codes.contains(change)) {
            CitationSupport::Supported
        } else {
            CitationSupport::Unsupported
        }
    }
}

fn guid_value(text: &str) -> &str {
    text.strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .unwrap_or(text)
}
