use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    string::ToString,
};
use core::fmt::{self, Display};

use itertools::Itertools;

use crate::{
    entities::{MappingTag, PartyGroup, ScalarTag},
    traits::PartyId,
};

#[derive(Debug, Clone)]
pub(crate) struct Either {
    left: ScalarTag,
    right: ScalarTag,
}

#[derive(Debug, Clone)]
pub(crate) enum ScalarCondition {
    And(BTreeSet<ScalarTag>),
    // For now we only need no more than 1 condtion (to be used in merge nodes).
    // This can be expaned to a vector if necessary.
    Or(Option<Either>),
}

impl ScalarCondition {
    /// Satisfied when all of the given scalars are ready.
    pub fn all_of(tags: impl IntoIterator<Item = ScalarTag>) -> Self {
        Self::And(tags.into_iter().collect())
    }

    /// Satisfied when either of the given scalars is ready.
    pub fn either(left: ScalarTag, right: ScalarTag) -> Self {
        Self::Or(Some(Either { left, right }))
    }

    pub fn empty() -> Self {
        Self::And(BTreeSet::new())
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::And(all_of) => all_of.is_empty(),
            Self::Or(maybe_either) => maybe_either.is_none(),
        }
    }
}

impl Display for ScalarCondition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        match self {
            Self::And(all_of) => write!(f, "ready({})", all_of.iter().map(ToString::to_string).join(" && ")),
            Self::Or(Some(either)) => write!(f, "ready({} || {})", either.left, either.right),
            Self::Or(None) => write!(f, "ready()"),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ElementCondition {
    all_of: BTreeSet<MappingTag>,
}

impl ElementCondition {
    /// Satisfied for an ID when the entries with that ID of all the given mappings are ready.
    pub fn all_of(tags: impl IntoIterator<Item = MappingTag>) -> Self {
        Self {
            all_of: tags.into_iter().collect(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct QuorumCondition<Id: PartyId> {
    tag: MappingTag,
    group: Box<dyn PartyGroup<Id>>,
}

impl<Id: PartyId> QuorumCondition<Id> {
    /// Satisfied when the IDs of the ready entries of the mapping form a quorum of `group`.
    pub fn new(tag: MappingTag, group: Box<dyn PartyGroup<Id>>) -> Self {
        Self { tag, group }
    }

    pub fn is_satisfiable(&self, banned_ids: &BTreeSet<Id>) -> bool {
        self.group.is_quorum_possible(banned_ids)
    }

    pub fn is_satisfied(&self, got_ids: &BTreeSet<Id>) -> bool {
        self.group.has_quorum(got_ids)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ScalarConditionWithState {
    current_condition: ScalarCondition,
}

impl ScalarConditionWithState {
    pub fn new(condition: ScalarCondition) -> Self {
        Self {
            current_condition: condition,
        }
    }

    pub fn update_with_scalar_ready(&mut self, tag: &ScalarTag) {
        match &mut self.current_condition {
            ScalarCondition::And(all_of) => {
                all_of.remove(tag);
            }
            ScalarCondition::Or(maybe_either) => {
                if let Some(either) = maybe_either
                    && (&either.left == tag || &either.right == tag)
                {
                    *maybe_either = None;
                }
            }
        }
    }

    pub fn is_satisfied(&self) -> bool {
        self.current_condition.is_empty()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ElementConditionWithState<Id: PartyId> {
    original_condition: ElementCondition,
    current_conditions: BTreeMap<Id, BTreeSet<MappingTag>>,
    triggered_for: BTreeSet<Id>,
}

impl<Id: PartyId> ElementConditionWithState<Id> {
    pub fn new(condition: ElementCondition, possible_ids: &BTreeSet<Id>) -> Self {
        let current_conditions = possible_ids
            .iter()
            .map(|id| (id.clone(), condition.all_of.clone()))
            .collect();
        Self {
            original_condition: condition,
            current_conditions,
            triggered_for: BTreeSet::new(),
        }
    }

    pub fn update_with_element_ready(&mut self, tag: &MappingTag, id: &Id) {
        self.current_conditions.get_mut(id).map(|tags| tags.remove(tag));
    }

    pub fn pop_satisfied(&mut self) -> Option<Id> {
        let id = self
            .current_conditions
            .iter()
            .find(|(_id, tags)| tags.is_empty())
            .map(|(id, _tags)| id.clone());

        if let Some(id) = id {
            self.current_conditions.remove(&id);
            self.triggered_for.insert(id.clone());
            Some(id)
        } else {
            None
        }
    }
}

#[derive(Debug)]
pub(crate) struct QuorumConditionWithState<Id: PartyId> {
    original_condition: QuorumCondition<Id>,
    got_ids: BTreeSet<Id>,
    banned_ids: BTreeSet<Id>,
}

impl<Id: PartyId> QuorumConditionWithState<Id> {
    pub fn new(condition: QuorumCondition<Id>) -> Self {
        Self {
            original_condition: condition,
            got_ids: BTreeSet::new(),
            banned_ids: BTreeSet::new(),
        }
    }

    pub fn update_with_banned_party(&mut self, id: &Id) {
        self.got_ids.remove(id);
        self.banned_ids.insert(id.clone());
    }

    pub fn is_satisfiable(&self) -> bool {
        self.original_condition.is_satisfiable(&self.banned_ids)
    }

    pub fn is_satisfied(&self) -> bool {
        self.original_condition.is_satisfied(&self.got_ids)
    }

    pub fn available_ids(self) -> BTreeSet<Id> {
        self.got_ids
    }

    pub fn update_with_element_ready(&mut self, tag: &MappingTag, id: &Id) {
        if &self.original_condition.tag == tag {
            self.got_ids.insert(id.clone());
        }
    }
}

impl Display for ScalarConditionWithState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "{}", self.current_condition)
    }
}

impl<Id: PartyId> Display for ElementConditionWithState<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(
            f,
            "element-ready({}) (triggered: {})",
            self.original_condition.all_of.iter().join(", "),
            self.triggered_for.len()
        )
    }
}

impl<Id: PartyId> Display for QuorumConditionWithState<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(
            f,
            "quorum({}, {}/{} (-{}))",
            self.original_condition.tag,
            self.got_ids.len(),
            self.original_condition.group.ids().len(),
            self.banned_ids.len()
        )
    }
}
