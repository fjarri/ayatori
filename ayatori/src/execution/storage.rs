use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    vec::Vec,
};

use crate::{
    entities::{AnyTag, MappingTag, RuntimeError, ScalarTag, Value},
    graph_representation::Side,
    traits::PartyId,
};

#[derive(Debug)]
pub(crate) struct Storage<Id> {
    scalars: BTreeMap<ScalarTag, Value>,
    mappings: BTreeMap<MappingTag, BTreeMap<Id, Value>>,
}

impl<Id: PartyId> Storage<Id> {
    pub fn new() -> Self {
        Self {
            scalars: BTreeMap::new(),
            mappings: BTreeMap::new(),
        }
    }

    pub fn get_scalar(&self, tag: &ScalarTag) -> Result<Value, RuntimeError> {
        Ok(self
            .scalars
            .get(tag)
            .ok_or_else(|| RuntimeError::new(format!("Scalar {tag} not found in storage")))?
            .clone())
    }

    pub fn set_scalar(&mut self, tag: &ScalarTag, value: Value) -> Result<(), RuntimeError> {
        match self.scalars.insert(tag.clone(), value) {
            None => Ok(()),
            Some(_) => Err(RuntimeError::new(format!(
                "Scalar {tag} already has an associated value"
            ))),
        }
    }

    pub fn get_mapping(&self, tag: &MappingTag) -> Result<&BTreeMap<Id, Value>, RuntimeError> {
        self.mappings
            .get(tag)
            .ok_or_else(|| RuntimeError::new(format!("Mapping {tag} not found in storage")))
    }

    /// Returns the entries of the mapping `tag` with the given IDs.
    pub fn get_entries(&self, tag: &MappingTag, indices: &BTreeSet<Id>) -> Result<BTreeMap<Id, Value>, RuntimeError> {
        let dict = self.get_mapping(tag)?;
        indices
            .iter()
            .map(|id| {
                dict.get(id)
                    .ok_or_else(|| RuntimeError::new(format!("{tag}[{id:?}] not found in storage")))
                    .map(|val| (id.clone(), val.clone()))
            })
            .collect()
    }

    /// Returns the value of whichever of the two (mutually exclusive) scalars is in storage.
    pub fn get_either(&self, left: &ScalarTag, right: &ScalarTag) -> Result<(Side, Value), RuntimeError> {
        match (self.scalars.get(left), self.scalars.get(right)) {
            (Some(left), None) => Ok((Side::Left, left.clone())),
            (None, Some(right)) => Ok((Side::Right, right.clone())),
            // If this error fires, it means that somehow the merge node is being executed
            // without either of the paths leading to it having stored its results successfully.
            (None, None) => Err(RuntimeError::new(format!(
                "Expected either {left} or {right} to be in storage"
            ))),
            // The arguments of a merge are checked to be mutually exclusive when it is created.
            (Some(_), Some(_)) => Err(RuntimeError::new(format!(
                "Expected only one of {left} or {right} to be in storage"
            ))),
        }
    }

    pub fn get_elem(&self, tag: &MappingTag, id: &Id) -> Result<Value, RuntimeError> {
        Ok(self
            .get_mapping(tag)?
            .get(id)
            .ok_or_else(|| RuntimeError::new(format!("{tag}[{id:?}] not found in storage")))?
            .clone())
    }

    pub fn set_elem(&mut self, tag: &MappingTag, id: &Id, value: Value) -> Result<(), RuntimeError> {
        let mapping = self.mappings.entry(tag.clone()).or_default();
        match mapping.insert(id.clone(), value) {
            None => Ok(()),
            Some(_) => Err(RuntimeError::new(format!(
                "{tag}[{id:?}] already has an associated value"
            ))),
        }
    }

    /// Returns the values of the given scalars.
    pub fn get_scalar_args(&self, tags: &[ScalarTag]) -> Result<Vec<Value>, RuntimeError> {
        tags.iter().map(|tag| self.get_scalar(tag)).collect()
    }

    /// Returns the values of the given scalars and the entries `index` of the given mappings.
    pub fn get_scalar_or_mapping_args(&self, index: &Id, tags: &[AnyTag]) -> Result<Vec<Value>, RuntimeError> {
        tags.iter()
            .map(|arg| match arg {
                AnyTag::Scalar(tag) => self.get_scalar(tag),
                AnyTag::Mapping(tag) => self.get_elem(tag, index),
            })
            .collect()
    }
}
