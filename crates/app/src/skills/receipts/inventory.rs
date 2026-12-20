//! Bundled verification binds snapshots to exact, reviewed release inventories.
use super::{SkillReceiptVerifier, invalid};
use crate::{AppError, CompiledSkill, SkillCompiler, SkillOrigin, hex, sha256};
use irmind_domain::SkillPackage;
use std::collections::BTreeMap;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoricalPackage {
    version: String,
    sha256: String,
}

type HistoricalInventories = BTreeMap<String, BTreeMap<String, HistoricalPackage>>;

fn historical_inventories() -> Result<HistoricalInventories, AppError> {
    serde_json::from_str(include_str!("historical-inventories.json")).map_err(|_| invalid())
}

fn matches_history(
    history: &HistoricalInventories,
    inventory: Option<&str>,
    skill: &CompiledSkill,
) -> bool {
    inventory
        .and_then(|id| history.get(id))
        .and_then(|packages| packages.get(skill.metadata().name().as_str()))
        .is_some_and(|identity| {
            identity.version == skill.metadata().version().as_str()
                && identity.sha256 == hex(skill.package().hash().as_bytes())
        })
}

impl SkillReceiptVerifier {
    pub fn verify_bundled(
        &self,
        packages: &[SkillPackage],
        compiler: &dyn SkillCompiler,
    ) -> Result<(), AppError> {
        let mut inventory_skills = BTreeMap::new();
        if packages.len() > 32 {
            return Err(invalid());
        }
        for package in packages {
            let skill = compiler.compile(package.clone())?;
            if inventory_skills
                .insert(skill.metadata().name().clone(), skill)
                .is_some()
            {
                return Err(invalid());
            }
        }
        let mut bytes = b"irmind-bundled-skill-inventory-v1\0".to_vec();
        bytes.extend_from_slice(&(inventory_skills.len() as u64).to_be_bytes());
        for (name, skill) in &inventory_skills {
            for text in [name.as_str(), skill.metadata().version().as_str()] {
                bytes.extend_from_slice(&(text.len() as u64).to_be_bytes());
                bytes.extend_from_slice(text.as_bytes());
            }
            bytes.extend_from_slice(skill.package().hash().as_bytes());
        }
        let inventory = hex(&sha256(&bytes));
        let history = historical_inventories()?;
        for snapshot in self.snapshots() {
            let skill = snapshot.compile(compiler)?;
            let name = skill.metadata().name();
            match snapshot.origin() {
                SkillOrigin::Bundled => {
                    let allowed = if snapshot.inventory() == Some(inventory.as_str()) {
                        inventory_skills.get(name).map(CompiledSkill::package)
                            == Some(skill.package())
                    } else {
                        matches_history(&history, snapshot.inventory(), &skill)
                    };
                    if !allowed {
                        return Err(invalid());
                    }
                }
                SkillOrigin::Catalog
                    if inventory_skills.contains_key(name)
                        || history
                            .values()
                            .any(|packages| packages.contains_key(name.as_str())) =>
                {
                    return Err(invalid());
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_inventory_commitments_match_their_members() {
        let history = historical_inventories();
        assert!(history.is_ok());
        let Some(history) = history.ok() else {
            return;
        };
        assert_eq!(history.len(), 2);
        for (inventory, packages) in history {
            let mut canonical = b"irmind-bundled-skill-inventory-v1\0".to_vec();
            canonical.extend_from_slice(&(packages.len() as u64).to_be_bytes());
            for (name, identity) in packages {
                for value in [name, identity.version] {
                    canonical.extend_from_slice(&(value.len() as u64).to_be_bytes());
                    canonical.extend_from_slice(value.as_bytes());
                }
                assert_eq!(identity.sha256.len(), 64);
                for i in (0..64).step_by(2) {
                    let byte = u8::from_str_radix(&identity.sha256[i..i + 2], 16);
                    assert!(byte.is_ok());
                    if let Ok(byte) = byte {
                        canonical.push(byte);
                    }
                }
            }
            assert_eq!(inventory, hex(&sha256(&canonical)));
        }
    }
}
