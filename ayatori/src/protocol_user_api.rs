//! The API to be used by the code that executes the protocol.

pub use crate::{
    entities::{Message, MessageId, PartyGroup, RuntimeError, SessionId, SpuriousError, ThresholdGroup},
    traits::{ExecutableProtocol, SessionParameters},
};

// Disabled while the internals are switched to the new graph API (Phase C1).
#[cfg(any())]
pub use crate::execution::{
    BCsSupportedMessageOut, BroadcastsSupported, DMsOnlyMessageOut, DeterministicTask, DirectMessagesOnly,
    DuplicateMessagesError, Evidence, InvalidMessageError, MessageAttributableError, RandomizedTask,
    ReachedOutputSession, SendTask, Session, SessionOutcome, SessionReport, SessionRunnerConfiguration, SessionState,
    SessionUpdate, Task, UnfinishableOutcome,
};

#[cfg(any())]
#[cfg(feature = "tokio")]
pub use crate::execution::tokio;
