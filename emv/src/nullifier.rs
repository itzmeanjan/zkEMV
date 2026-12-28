use ark_bn254::Fr;

use crate::{
    Context, Origin,
    field::{DomainSeparator, HashInput, LANE_BYTE_LEN, ToBeByteArray},
    layout::FIELD_BYTE_LEN,
};

const LANE_COUNT: usize = 6;
const ICC_MODULUS_MAX_BYTE_LEN: usize = LANE_COUNT * LANE_BYTE_LEN;

const DOMAIN_SEPARATOR_INDEX: usize = 0;
const SCOPE_INDEX: usize = DOMAIN_SEPARATOR_INDEX + 1;
const FIRST_LANE_INDEX: usize = SCOPE_INDEX + 1;
const HASH_INPUT_FIELD_COUNT: usize = FIRST_LANE_INDEX + LANE_COUNT;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Nullifier([u8; FIELD_BYTE_LEN]);

impl Nullifier {
    pub(crate) fn derive(icc_modulus: IccModulus<'_>, scope: Scope) -> Self {
        let digest = HashInput::new(DomainSeparator::NULLIFIER)
            .with_field(scope.to_field())
            .with_lanes(icc_modulus.0)
            .zero_padded_to(HASH_INPUT_FIELD_COUNT)
            .digest();
        Self::from_circuit_output(digest.to_field())
    }

    pub(crate) fn from_circuit_output(output: Fr) -> Self {
        Self(output.to_be_byte_array())
    }

    #[must_use]
    pub fn to_be_bytes(self) -> [u8; FIELD_BYTE_LEN] {
        self.0
    }
}

#[derive(Clone, Copy)]
pub(crate) struct IccModulus<'a>(&'a [u8]);

impl<'a> IccModulus<'a> {
    pub(crate) fn from_be_bytes(bytes: &'a [u8]) -> Option<Self> {
        (bytes.len() <= ICC_MODULUS_MAX_BYTE_LEN).then_some(Self(bytes))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Scope(Fr);

impl Scope {
    pub(crate) fn new(origin: &Origin, context: Option<&Context>) -> Self {
        let mut input = HashInput::new(DomainSeparator::SCOPE).with_length_prefixed_lanes(origin.as_ref().as_bytes());
        if let Some(context) = context {
            input = input.with_length_prefixed_lanes(context.as_ref().as_bytes());
        }
        Self(input.digest().to_field())
    }

    pub(crate) fn to_field(self) -> Fr {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;

    use super::{IccModulus, Nullifier, Scope};
    use crate::{Context, Origin};

    #[test]
    fn nullifier_known_answer() {
        let modulus: Vec<u8> = (1..=128).collect();
        let nullifier = IccModulus::from_be_bytes(&modulus).map(|modulus| Nullifier::derive(modulus, Scope(Fr::from(7u8))));
        assert_eq!(
            nullifier.map(|nullifier| const_hex::encode(nullifier.to_be_bytes())),
            Some("10bea8dfa6f518e8c2f41fd4bec8efbbb0932081fb73a04a9a6b7d71aa0c48ba".to_owned())
        );
    }

    #[test]
    fn icc_modulus_longer_than_six_lanes_is_rejected() {
        assert!(IccModulus::from_be_bytes(&[1; 186]).is_some());
        assert!(IccModulus::from_be_bytes(&[1; 187]).is_none());
    }

    #[test]
    fn scope_separates_the_origin_from_the_context() {
        let scope_of = |host_name, context: Option<&Context>| Origin::try_from(host_name).ok().map(|origin| Scope::new(&origin, context).to_field());
        let context = Context::try_from("m").ok();
        assert!(context.is_some());

        let origin_and_context = scope_of("example.co", context.as_ref());
        assert!(origin_and_context.is_some());
        assert_ne!(origin_and_context, scope_of("example.com", None));
        assert_ne!(origin_and_context, scope_of("example.co", None));
    }
}
