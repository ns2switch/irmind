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
            links: EvidenceLinks::new(sealed, false),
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
            .map(|view| view.known)
    }
}

pub(super) struct EvidenceLinks {
    references: BTreeSet<String>,
    inventory: Option<SealInventoryBuilder>,
    sealed: bool,
}

impl EvidenceLinks {
    pub(super) fn new(sealed: bool, prepare_seal: bool) -> Self {
        Self {
            references: BTreeSet::new(),
            inventory: (sealed || prepare_seal).then(SealInventoryBuilder::default),
            sealed,
        }
    }

    pub(super) fn accept(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        if let Some(reference) = &entry.evidence {
            self.references.insert(reference.clone());
        }
        if let Some(inventory) = &mut self.inventory {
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
    ) -> Result<EvidenceView, AppError> {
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
        let manifest = self
            .inventory
            .map(|mut inventory| {
                if !inventory.has_mapped_artifacts() {
                    return Ok(copied.join(","));
                }
                for hash in &copied {
                    inventory.add_evidence(hash)?;
                }
                inventory
                    .commitment()?
                    .encode()
                    .map_err(|_| AppError::InvalidChain(head.seq))
            })
            .transpose()?;
        if self.sealed && manifest.as_deref() != Some(&head.payload) {
            return Err(AppError::InvalidChain(head.seq));
        }
        Ok(EvidenceView {
            copied,
            known: evidence,
            manifest,
        })
    }
}

pub(super) struct EvidenceView {
    pub(super) copied: Vec<String>,
    pub(super) known: BTreeSet<String>,
    pub(super) manifest: Option<String>,
}
