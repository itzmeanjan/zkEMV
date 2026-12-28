use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField, Zero};
use taceo_poseidon2::bn254::t4::permutation_in_place;

use crate::layout::FIELD_BYTE_LEN;

const SPONGE_WIDTH: usize = 4;
const SPONGE_RATE: usize = SPONGE_WIDTH - 1;
const LENGTH_TAG_SCALE: u128 = 1 << u64::BITS;

pub(crate) const LANE_BYTE_LEN: usize = 31;

#[derive(Clone, Copy)]
pub(crate) struct Poseidon2Digest(Fr);

impl Poseidon2Digest {
    pub(crate) fn of(input: &[Fr]) -> Self {
        let mut state = [Fr::zero(); SPONGE_WIDTH];
        if let Some(capacity) = state.last_mut() {
            *capacity = Fr::from_be_bytes_mod_order(&input.len().to_be_bytes()) * Fr::from(LENGTH_TAG_SCALE);
        }

        for block in input.chunks(SPONGE_RATE) {
            for (lane, x) in state.iter_mut().zip(block) {
                *lane += x;
            }
            permutation_in_place(&mut state);
        }

        if input.is_empty() {
            permutation_in_place(&mut state);
        }

        let [digest, ..] = state;
        Self(digest)
    }

    pub(crate) fn to_field(self) -> Fr {
        self.0
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DomainSeparator(&'static [u8]);

impl DomainSeparator {
    pub(crate) const CIRCUIT_ID: Self = Self(b"zkEMV circuit id v1");
    pub(crate) const NULLIFIER: Self = Self(b"zkEMV nullifier v1");
    pub(crate) const SCOPE: Self = Self(b"zkEMV scope v1");
}

pub(crate) struct HashInput(Vec<Fr>);

impl HashInput {
    pub(crate) fn new(domain_separator: DomainSeparator) -> Self {
        Self(vec![Fr::from_be_bytes_mod_order(domain_separator.0)])
    }

    pub(crate) fn with_field(mut self, field: Fr) -> Self {
        self.0.push(field);
        self
    }

    pub(crate) fn with_lanes(mut self, bytes: &[u8]) -> Self {
        self.0.extend(bytes.chunks(LANE_BYTE_LEN).map(Fr::from_be_bytes_mod_order));
        self
    }

    pub(crate) fn with_length_prefixed_lanes(self, bytes: &[u8]) -> Self {
        self.with_field(Fr::from_be_bytes_mod_order(&bytes.len().to_be_bytes())).with_lanes(bytes)
    }

    pub(crate) fn zero_padded_to(mut self, field_count: usize) -> Self {
        self.0.resize(field_count, Fr::zero());
        self
    }

    pub(crate) fn digest(&self) -> Poseidon2Digest {
        Poseidon2Digest::of(&self.0)
    }
}

pub(crate) trait ToBeByteArray: Copy {
    fn to_be_byte_array(self) -> [u8; FIELD_BYTE_LEN];
}

impl ToBeByteArray for Fr {
    fn to_be_byte_array(self) -> [u8; FIELD_BYTE_LEN] {
        let mut bytes = [0; FIELD_BYTE_LEN];
        bytes.copy_from_slice(&self.into_bigint().to_bytes_be());
        bytes
    }
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;

    use super::{Poseidon2Digest, ToBeByteArray};

    fn digest_hex(input: &[Fr]) -> String {
        const_hex::encode(Poseidon2Digest::of(input).to_field().to_be_byte_array())
    }

    #[test]
    fn digest_matches_the_circuits() {
        assert_eq!(
            digest_hex(&[Fr::from(1000u16)]),
            "16433a80e26a23547e25d61dd95fd5793d1ca2dcd78ae64cd146d3b99a35fa7c"
        );
        assert_eq!(
            digest_hex(&[1000u16, 2000, 3000].map(Fr::from)),
            "0f1badcd0d52ced816fb6e6826fdf66ada038135d53cbb993f320ca6529223cd"
        );
    }
}
