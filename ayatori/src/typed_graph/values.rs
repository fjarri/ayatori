//! The values of the nodes assembled by the graph processing from other nodes' values
//! (`collect` and `merge`), which therefore cannot be created as typed values directly.
//!
//! They hold the erased values and give typed access to them.

use alloc::collections::BTreeMap;
use core::{fmt, marker::PhantomData};

use derive_where::derive_where;

use super::{
    entities::{Either, Erasable, RuntimeError, SessionParameters, Value},
    graph::Side,
};

/// The value of a [`collect`](super::collect) node: the entries of a mapping for a quorum of IDs.
#[derive_where(Clone)]
pub struct Collection<SP: SessionParameters, T> {
    entries: BTreeMap<SP::Verifier, Value>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T: Erasable> Collection<SP, T> {
    /// Checks the types of the entries and wraps them.
    fn new(entries: BTreeMap<SP::Verifier, Value>) -> Result<Self, RuntimeError> {
        for value in entries.values() {
            value.downcast_ref::<T>()?;
        }
        Ok(Self {
            entries,
            phantom: PhantomData,
        })
    }

    /// Wraps the collected entries into an erased `Collection<SP, T>`; stored in the `collect` node.
    pub(crate) fn make_value(entries: BTreeMap<SP::Verifier, Value>) -> Result<Value, RuntimeError> {
        Self::new(entries).map(Value::new)
    }

    /// Returns the entry for `id`, if it was collected.
    pub fn get(&self, id: &SP::Verifier) -> Option<&T> {
        self.entries.get(id).and_then(|value| value.downcast_ref::<T>().ok())
    }

    /// Iterates over the collected entries in the order of IDs.
    pub fn iter(&self) -> impl Iterator<Item = (&SP::Verifier, &T)> {
        // The types were checked on creation, so nothing is skipped.
        self.entries
            .iter()
            .filter_map(|(id, value)| value.downcast_ref::<T>().ok().map(|value| (id, value)))
    }

    /// Iterates over the IDs of the collected entries.
    pub fn keys(&self) -> impl Iterator<Item = &SP::Verifier> {
        self.entries.keys()
    }

    /// Iterates over the collected entries in the order of IDs.
    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.iter().map(|(_id, value)| value)
    }

    /// Returns `true` if the entry for `id` was collected.
    pub fn contains_key(&self, id: &SP::Verifier) -> bool {
        self.entries.contains_key(id)
    }

    /// The number of collected entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if nothing was collected (only possible for an empty quorum).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<SP: SessionParameters, T: Erasable> fmt::Debug for Collection<SP, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

/// The value of a [`merge`](super::merge) node: the value of whichever argument was computed.
#[derive_where(Clone)]
pub struct MergedValue<L, R> {
    side: Side,
    value: Value,
    phantom: PhantomData<fn() -> (L, R)>,
}

impl<L: Erasable, R: Erasable> MergedValue<L, R> {
    /// Wraps the value of the computed argument into an erased `MergedValue<L, R>`; stored in the `merge` node.
    pub(crate) fn make_value(side: Side, value: Value) -> Result<Value, RuntimeError> {
        match side {
            Side::Left => value.downcast_ref::<L>().map(|_| ())?,
            Side::Right => value.downcast_ref::<R>().map(|_| ())?,
        }
        Ok(Value::new(Self {
            side,
            value,
            phantom: PhantomData,
        }))
    }

    /// Returns the value of the argument that was computed.
    pub fn get(&self) -> Either<&L, &R> {
        // The type was checked on creation, so the fallbacks are never used.
        match self.side {
            Side::Left => self.value.downcast_ref::<L>().map_or_else(
                |_| unreachable!("the type of the merged value was checked on creation"),
                Either::Left,
            ),
            Side::Right => self.value.downcast_ref::<R>().map_or_else(
                |_| unreachable!("the type of the merged value was checked on creation"),
                Either::Right,
            ),
        }
    }
}

impl<L: Erasable, R: Erasable> fmt::Debug for MergedValue<L, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MergedValue({:?})", self.get())
    }
}

/// The value of a merge of two `sent` nodes (never used by anyone).
#[expect(clippy::unnecessary_wraps, reason = "has to match the `MakeMerged` signature")]
pub(crate) fn make_merged_sent(_side: Side, _value: Value) -> Result<Value, RuntimeError> {
    Ok(Value::new(()))
}

/// The value of the `sent-all` node of a direct message (never used by anyone).
#[expect(clippy::unnecessary_wraps, reason = "has to match the `MakeCollected` signature")]
pub(crate) fn make_sent_all<SP: SessionParameters>(
    _entries: BTreeMap<SP::Verifier, Value>,
) -> Result<Value, RuntimeError> {
    Ok(Value::new(()))
}

/// Assembles the value of a `collect` node from the collected entries.
pub(crate) type MakeCollected<SP> =
    fn(BTreeMap<<SP as SessionParameters>::Verifier, Value>) -> Result<Value, RuntimeError>;

/// Assembles the value of a `merge` node from the value of the computed argument.
pub(crate) type MakeMerged = fn(Side, Value) -> Result<Value, RuntimeError>;
