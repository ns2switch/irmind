use crate::{
    AppError, CancellationToken, CaseId, Engine, SealInventoryBuilder, SignedEntry, hex,
    large_case::ManifestIndexBuilder, sha256,
};
use std::collections::BTreeSet;

pub(super) struct EvidenceReplay {
    manifests: ManifestIndexBuilder,
    links: EvidenceLinks,
}

impl EvidenceReplay {
    pub(super) fn new(sealed: bool) -> Self {
        Self {
            manifests: ManifestIndexBuilder::default(),
            links: EvidenceLinks::new(sealed),
        }
    }

    pub(super) fn accept(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        self.manifests.accept(entry)?;
        self.links.accept(entry)
    }

    pub(super) fn finish(
        self,
        engine: &Engine<'_>,
        id: &CaseId,
        head: &SignedEntry,
        cancel: &CancellationToken,
    ) -> Result<BTreeSet<String>, AppError> {
        let sources = self
            .manifests
            .verified_source_hashes(head.seq)?
            .into_iter()
            .map(|hash| hash.as_str().to_owned())
            .collect();
        self.links
            .finish(engine, id, head, cancel, sources)
            .map(|(_, evidence)| evidence)
    }
}

pub(super) struct EvidenceLinks {
    references: BTreeSet<String>,
    sealed_inventory: Option<SealInventoryBuilder>,
}

impl EvidenceLinks {
    pub(super) fn new(sealed: bool) -> Self {
        Self {
            references: BTreeSet::new(),
            sealed_inventory: sealed.then(SealInventoryBuilder::default),
        }
    }

    pub(super) fn accept(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        if let Some(reference) = &entry.evidence {
            self.references.insert(reference.clone());
        }
        if let Some(inventory) = &mut self.sealed_inventory {
            inventory.accept(entry)?;
        }
        Ok(())
    }

    pub(super) fn finish(
        self,
        engine: &Engine<'_>,
        id: &CaseId,
        head: &SignedEntry,
        cancel: &CancellationToken,
        mut evidence: BTreeSet<String>,
    ) -> Result<(Vec<String>, BTreeSet<String>), AppError> {
        let copied = engine.evidence_store.evidence_hashes(id)?;
        for hash in &copied {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let bytes = engine.evidence_store.get_evidence(id, hash)?;
            if hex(&sha256(&bytes)) != *hash {
                return Err(AppError::EvidenceMismatch(hash.clone()));
            }
            evidence.insert(hash.clone());
        }
        if let Some(hash) = self.references.difference(&evidence).next() {
            return Err(AppError::EvidenceMismatch(hash.clone()));
        }
        if let Some(mut inventory) = self.sealed_inventory {
            if inventory.has_mapped_artifacts() {
                for hash in &copied {
                    inventory.add_evidence(hash)?;
                }
                inventory
                    .verify(&head.payload)
                    .map_err(|_| AppError::InvalidChain(head.seq))?;
            } else if head.payload != copied.join(",") {
                return Err(AppError::InvalidChain(head.seq));
            }
        }
        Ok((copied, evidence))
    }
}
