//! Versioned registry of rule families.
//!
//! The registry is the single source of truth for which rule identifiers a
//! peer understands, at which version, and in which challenge mode. Nothing
//! outside the registry can introduce a rule into a handshake: unknown or
//! unsupported identifiers are rejected before parameters are decoded.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::error::DraError;
use crate::rules::families::{standard_families, RuleDescriptor, RuleFamily, RuleMode};

/// Advertised and negotiated (rule identifier, rule version) pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RuleCapability {
    pub id: u16,
    pub version: u16,
}

/// Immutable, versioned registry of rule families.
#[derive(Default)]
pub struct RuleRegistry {
    families: BTreeMap<u16, Arc<dyn RuleFamily>>,
}

impl RuleRegistry {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Registry containing every family shipped with this crate.
    pub fn standard() -> Self {
        let mut registry = Self::empty();
        for family in standard_families() {
            registry
                .register(Arc::from(family))
                .expect("standard families have unique identifiers");
        }
        registry
    }

    /// Register a family. Duplicate identifiers are rejected.
    pub fn register(&mut self, family: Arc<dyn RuleFamily>) -> Result<(), DraError> {
        let id = family.descriptor().id;
        if self.families.contains_key(&id) {
            return Err(DraError::DuplicateRule);
        }
        self.families.insert(id, family);
        Ok(())
    }

    pub fn family(&self, id: u16) -> Option<&Arc<dyn RuleFamily>> {
        self.families.get(&id)
    }

    pub fn descriptor(&self, id: u16) -> Result<RuleDescriptor, DraError> {
        self.families
            .get(&id)
            .map(|f| f.descriptor())
            .ok_or(DraError::UnknownRule)
    }

    /// Exact (identifier, version) lookup; versions are not ranges.
    pub fn supports(&self, id: u16, version: u16) -> bool {
        self.families
            .get(&id)
            .is_some_and(|f| f.descriptor().version == version)
    }

    pub fn mode(&self, id: u16) -> Result<RuleMode, DraError> {
        Ok(self.descriptor(id)?.mode)
    }

    /// All capabilities this registry can advertise, sorted canonically.
    pub fn capabilities(&self) -> Vec<RuleCapability> {
        self.families
            .values()
            .map(|f| {
                let d = f.descriptor();
                RuleCapability {
                    id: d.id,
                    version: d.version,
                }
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.families.len()
    }

    pub fn is_empty(&self) -> bool {
        self.families.is_empty()
    }
}
