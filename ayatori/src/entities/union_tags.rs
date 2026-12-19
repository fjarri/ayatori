use serde::{Deserialize, Serialize};

use super::{
    errors::UnionCastError,
    specific_tags::{
        CollectedTag, ComputedMappingTag, ComputedScalarTag, FirstOfTag, LocalSignedBCTag, LocalSignedDMTag,
        MergedScalarTag, ReceivedForwardTag, ReceivedTag, RemoteSignedTag, ScalarArgumentTag, SentAllTag, SentBCTag,
        SentDMTag, TransposedForwardTag, VerifiedForwardTag,
    },
};

macro_rules! define_tag_union {
    (
        $union_name:ident
        {
            $($variant:ident($tag_type:ident)),+ $(,)?
        }
    ) => {
        #[derive(displaydoc::Display, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        pub(crate) enum $union_name {
            $(
                #[displaydoc("{0}")]
                $variant($tag_type),
            )+
        }
    };
}

define_tag_union!(
    ScalarTag
    {
        Computed(ComputedScalarTag),
        LocalSigned(LocalSignedBCTag),
        Sent(SentBCTag),
        Merged(MergedScalarTag),
        Argument(ScalarArgumentTag),
        Collected(CollectedTag),
        SentAll(SentAllTag),
        FirstOf(FirstOfTag),
    }
);

define_tag_union!(
    MappingTag
    {
        Computed(ComputedMappingTag),
        Sent(SentDMTag),
        Received(ReceivedTag),
        LocalSigned(LocalSignedDMTag),
        RemoteSigned(RemoteSignedTag),
        VerifiedForward(VerifiedForwardTag),
        TransposedForward(TransposedForwardTag),
        ReceivedForward(ReceivedForwardTag),
    }
);

#[derive(displaydoc::Display, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) enum AnyTag {
    #[displaydoc("{0}")]
    Scalar(ScalarTag),
    #[displaydoc("{0}")]
    Mapping(MappingTag),
}

impl TryFrom<AnyTag> for ScalarTag {
    type Error = UnionCastError;
    fn try_from(source: AnyTag) -> Result<Self, Self::Error> {
        match source {
            AnyTag::Scalar(tag) => Ok(tag),
            AnyTag::Mapping(_) => Err(UnionCastError),
        }
    }
}

impl TryFrom<AnyTag> for MappingTag {
    type Error = UnionCastError;
    fn try_from(source: AnyTag) -> Result<Self, Self::Error> {
        match source {
            AnyTag::Scalar(_) => Err(UnionCastError),
            AnyTag::Mapping(tag) => Ok(tag),
        }
    }
}
