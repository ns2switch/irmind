#![forbid(unsafe_code)]
//! Linux mappings are separate modules; only decoding belongs to parser-linux.
mod audit;
mod auth_extraction;
pub use audit::AuditMapping;
pub use auth_extraction::AuthExtractionMapping;
use irmind_domain::EvidenceHash;
use irmind_mapping_contracts::{
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1},
};
use irmind_mapping_tables::TableMapping;

macro_rules! table_module {
    ($name:ident, $id:literal, $file:literal, $digest:literal) => {
        pub struct $name(TableMapping);
        impl $name {
            pub fn new() -> Result<Self, MappingError> {
                let digest =
                    EvidenceHash::parse($digest).map_err(|_| MappingError::InvalidDefinition)?;
                TableMapping::bundled(include_str!($file), &digest).map(Self)
            }
        }
        impl SourceMapper for $name {
            fn manifest(&self) -> &MappingManifest {
                self.0.manifest()
            }
            fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
                self.0.map(source)
            }
        }
        impl MappingModule for $name {
            fn module_manifest(&self) -> &'static ModuleManifest {
                const MANIFEST: ModuleManifest = ModuleManifest {
                    id: $id,
                    version: "0.1.0",
                    ports: &[ModulePort::SourceMapper],
                    tools: &[],
                    config: &[],
                };
                &MANIFEST
            }
        }
    };
}
table_module!(
    SshdMapping,
    "mapping-linux-sshd",
    "sshd.toml",
    "5d5d344a20ff41ddc5943e680a448de3fa444dba47b3322fe02641a2950d1f5e"
);
table_module!(
    SudoMapping,
    "mapping-linux-sudo",
    "sudo.toml",
    "558dd3552762caa1ab76649db8e3adfb750758e23cdc051919f85b722c8c6072"
);
table_module!(
    SuMapping,
    "mapping-linux-su",
    "su.toml",
    "93bffdc43ac6f1cdcd78bdafc146cf80ea864a68e995dd660f25e16fa6745759"
);
table_module!(
    HttpMapping,
    "mapping-linux-http",
    "http.toml",
    "ec4cd6918193f1a21f17f0da7cf44ba6ec034d5a008e9fb959c4da83f7985f6c"
);

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
