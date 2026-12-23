//! Compiled-in methodology candidates. Presence never implies activation.
use super::{CompiledSkill, SkillError, SkillPackage, decode_skill_package};
use irmind_domain::SkillResource;

mod inventory;

pub fn bundled_skill_candidates() -> Result<Vec<CompiledSkill>, SkillError> {
    inventory::METHODS
        .iter()
        .map(|(method, reference, contents)| {
            let package = SkillPackage::new([
                SkillResource::new("SKILL.md", method)?,
                SkillResource::new(reference, contents)?,
            ])?;
            decode_skill_package(package)
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn historical_aws_credential_compromise() -> Result<CompiledSkill, SkillError> {
    let package = SkillPackage::new([
        SkillResource::new(
            "SKILL.md",
            include_bytes!("bundled/fixtures/aws-credential-compromise-v0.1.1/SKILL.md"),
        )?,
        SkillResource::new(
            "references/operations.csv",
            include_bytes!(
                "bundled/fixtures/aws-credential-compromise-v0.1.1/references/operations.csv"
            ),
        )?,
    ])?;
    decode_skill_package(package)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::TomlSkillCompiler;
    use irmind_app::ContentGuard as _;

    #[test]
    fn unchanged_initial_packages_keep_their_published_identities() {
        let packages = bundled_skill_candidates().unwrap();
        for (name, hash) in [
            (
                "linux-triage",
                "be4a83e88922a5b0fec026cd96d7b3d8eaf6e9f81487e5a60fca411d4d9f42e5",
            ),
            (
                "windows-triage",
                "50ca091e3379c589017459d1d210dec8d571b0c16f9e8e1e45312bc587bce57d",
            ),
        ] {
            let package = packages
                .iter()
                .find(|s| s.metadata().name().as_str() == name)
                .unwrap();
            assert_eq!(irmind_app::hex(package.package().hash().as_bytes()), hash);
        }
    }

    #[test]
    fn published_bundled_receipts_verify_only_with_their_exact_inventory() {
        use irmind_app::{SignedEntry, SkillOrigin, SkillReceiptVerifier, SkillSnapshotV2};
        use irmind_domain::{Actor, AuditEventKind};

        fn check(skill: &CompiledSkill, inventory: &str) -> bool {
            let hash: [u8; 32] = hex::decode(inventory).unwrap().try_into().unwrap();
            let snapshot = SkillSnapshotV2::new(skill, SkillOrigin::Bundled, hash);
            let receipt = SignedEntry {
                seq: 1,
                case_id: "synthetic".into(),
                at: 0,
                actor: Actor::Analyst,
                origin: "system".into(),
                kind: AuditEventKind::SkillSnapshotV2,
                payload: snapshot.encode().unwrap(),
                evidence: None,
                prev: [0; 32],
                hash: [0; 32],
                sig: Vec::new(),
                public_key: Vec::new(),
            };
            let mut verified = SkillReceiptVerifier::default();
            verified.accept(&receipt, &TomlSkillCompiler).unwrap();
            // The currently loaded inventory differs, as it will after an update.
            verified.verify_bundled(&[], &TomlSkillCompiler).is_ok()
        }

        let inventory_15 = "e17107fb3cf931b47b9bc78aaed66c2e11ee9bd377d209747fecf97b7512610e";
        let inventory_23 = "84096d15801b99b1926ced6856e861fb5f03b86a4b003a00bb66a222ca274a52";
        let unknown = "1111111111111111111111111111111111111111111111111111111111111111";
        let packages = bundled_skill_candidates().unwrap();
        let package = |name| {
            packages
                .iter()
                .find(|method| method.metadata().name().as_str() == name)
                .unwrap()
        };
        let historical = historical_aws_credential_compromise().unwrap();
        assert!(check(package("windows-triage"), inventory_15));
        assert!(check(&historical, inventory_23));
        assert!(!check(&historical, inventory_15));
        assert!(!check(package("aws-credential-compromise"), inventory_23));
        assert!(!check(package("windows-triage"), unknown));
    }

    #[test]
    fn bundled_methods_use_the_shared_compiler_guard_and_immutable_package_contract() {
        let methods = bundled_skill_candidates().unwrap();
        assert_eq!(methods.len(), 23);
        let names: Vec<_> = methods
            .iter()
            .map(|m| m.metadata().name().as_str())
            .collect();
        assert_eq!(
            names,
            [
                "aws-credential-compromise",
                "aws-s3-data-exfiltration",
                "azure-entra-identity-compromise",
                "endpoint-edr-triage",
                "gcp-service-account-abuse",
                "github-supply-chain",
                "google-workspace-compromise",
                "k8s-cluster-compromise",
                "k8s-workload-compromise",
                "linux-persistence",
                "linux-triage",
                "linux-webshell",
                "m365-bec",
                "macos-compromise",
                "malware-execution-triage",
                "network-c2-beaconing",
                "okta-identity-compromise",
                "phishing-email-triage",
                "web-server-compromise",
                "windows-lateral-movement",
                "windows-persistence",
                "windows-ransomware",
                "windows-triage",
            ]
        );
        let expected: std::collections::BTreeMap<String, String> =
            serde_json::from_str(include_str!("../../../../skills/package-identities.json"))
                .unwrap();
        let guard = irmind_security::MandatoryGuard::new().unwrap();
        for method in methods {
            assert_eq!(method.package().resources().len(), 2);
            let version = match method.metadata().name().as_str() {
                "gcp-service-account-abuse"
                | "network-c2-beaconing"
                | "azure-entra-identity-compromise"
                | "aws-credential-compromise"
                | "aws-s3-data-exfiltration" => "0.1.2",
                _ => "0.1.0",
            };
            assert_eq!(method.metadata().version().as_str(), version);
            assert_eq!(
                expected.get(method.metadata().name().as_str()),
                Some(&irmind_app::hex(method.package().hash().as_bytes()))
            );
            irmind_testkit::run_skill_compiler_contract(&TomlSkillCompiler, method.package())
                .unwrap();
            assert!(
                !method
                    .metadata()
                    .tools()
                    .iter()
                    .any(|tool| tool.starts_with("siem_")
                        || tool.starts_with("ti_")
                        || tool.starts_with("cloud_"))
            );
            for resource in method.package().resources().values() {
                let screened = guard.screen(resource.untrusted_text()).unwrap();
                assert!(
                    screened.detections.is_empty(),
                    "{} {}: {:?}",
                    method.metadata().name().as_str(),
                    resource.path().as_str(),
                    screened.detections
                );
            }
        }
    }
}
