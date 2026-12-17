use std::iter;

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use num_bigint::BigUint;
use taceo_poseidon2::bn254::t4::permutation_in_place;

pub(crate) const TREE_DEPTH: usize = 24;
const TREE_ARITY: usize = 2;

const SPONGE_WIDTH: usize = 4;
const SPONGE_RATE: usize = SPONGE_WIDTH - 1;
const LENGTH_TAG_SCALE: u128 = 1 << u64::BITS;

pub(crate) struct MerkleTree {
    levels_from_leaves: Vec<Level>,
}

impl MerkleTree {
    pub(crate) fn new(leaves: impl IntoIterator<Item = u128>) -> Self {
        let leaf_level = Level {
            nodes: leaves.into_iter().map(Fr::from).collect(),
            empty_node: Fr::from(0_u8),
        };
        Self {
            levels_from_leaves: iter::successors(Some(leaf_level), |level| Some(level.parents())).take(TREE_DEPTH + 1).collect(),
        }
    }

    pub(crate) fn root(&self) -> BigUint {
        self.levels_from_leaves[TREE_DEPTH].node(0)
    }

    pub(crate) fn siblings(&self, slot: usize) -> Vec<BigUint> {
        self.levels_from_leaves[..TREE_DEPTH]
            .iter()
            .enumerate()
            .map(|(height, level)| level.node((slot >> height) ^ 1))
            .collect()
    }
}

struct Level {
    nodes: Vec<Fr>,
    empty_node: Fr,
}

impl Level {
    fn node(&self, index: usize) -> BigUint {
        let node = self.nodes.get(index).unwrap_or(&self.empty_node);
        BigUint::from_bytes_be(&node.into_bigint().to_bytes_be())
    }

    fn parents(&self) -> Self {
        Self {
            nodes: self
                .nodes
                .chunks(TREE_ARITY)
                .map(|children| poseidon2(&[children[0], children.get(1).copied().unwrap_or(self.empty_node)]))
                .collect(),
            empty_node: poseidon2(&[self.empty_node, self.empty_node]),
        }
    }
}

fn poseidon2(input: &[Fr]) -> Fr {
    let mut state = [Fr::from(0_u8); SPONGE_WIDTH];
    state[SPONGE_RATE] = Fr::from(u64::try_from(input.len()).unwrap()) * Fr::from(LENGTH_TAG_SCALE);
    for block in input.chunks(SPONGE_RATE) {
        for (lane, element) in state.iter_mut().zip(block) {
            *lane += element;
        }
        permutation_in_place(&mut state);
    }
    state[0]
}
