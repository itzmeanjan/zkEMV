use ark_bn254::Fr;
use ark_ff::{PrimeField, Zero};

use crate::field::Poseidon2Digest;

pub(crate) const TREE_DEPTH: usize = 24;
const TREE_ARITY: usize = 2;
const SLOT_COUNT: usize = 1 << TREE_DEPTH;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Slot(usize);

impl Slot {
    pub(crate) fn from_u64(slot: u64) -> Option<Self> {
        usize::try_from(slot).ok().filter(|&index| index < SLOT_COUNT).map(Self)
    }

    pub(crate) fn index(self) -> usize {
        self.0
    }

    pub(crate) fn to_field(self) -> Fr {
        Fr::from_be_bytes_mod_order(&self.0.to_be_bytes())
    }
}

#[derive(Debug)]
struct Level {
    nodes: Vec<Fr>,
    empty_node: Fr,
}

impl Level {
    fn node(&self, index: usize) -> Fr {
        self.nodes.get(index).copied().unwrap_or(self.empty_node)
    }

    fn parents(&self) -> Self {
        Self {
            nodes: self
                .nodes
                .chunks(TREE_ARITY)
                .map(|children| match children {
                    &[left, right] => Poseidon2Digest::of(&[left, right]).to_field(),
                    _ => Poseidon2Digest::of(&[children.first().copied().unwrap_or(self.empty_node), self.empty_node]).to_field(),
                })
                .collect(),
            empty_node: Poseidon2Digest::of(&[self.empty_node, self.empty_node]).to_field(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Tree {
    levels_below_root: [Level; TREE_DEPTH],
    root: Fr,
}

impl Tree {
    pub(crate) fn new(leaves: Vec<Fr>) -> Self {
        let mut level = Level {
            nodes: leaves,
            empty_node: Fr::zero(),
        };
        let levels_below_root = std::array::from_fn(|_| {
            let parents = level.parents();
            std::mem::replace(&mut level, parents)
        });
        Self {
            levels_below_root,
            root: level.node(0),
        }
    }

    pub(crate) fn root(&self) -> Fr {
        self.root
    }

    pub(crate) fn path(&self, slot: Slot) -> [Fr; TREE_DEPTH] {
        let mut index = slot.index();
        self.levels_below_root.each_ref().map(|level| {
            let sibling = level.node(index ^ 1);
            index >>= 1;
            sibling
        })
    }
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;
    use ark_ff::Zero;

    use super::{Slot, TREE_DEPTH, Tree};
    use crate::field::Poseidon2Digest;

    fn parent(left: Fr, right: Fr) -> Fr {
        Poseidon2Digest::of(&[left, right]).to_field()
    }

    #[test]
    fn root_hashes_up_from_the_leaves() {
        let [first, second, third] = [1u8, 2, 3].map(Fr::from);
        let mut empty_node = parent(Fr::zero(), Fr::zero());
        let mut node = parent(parent(first, second), parent(third, Fr::zero()));
        for _ in 2..TREE_DEPTH {
            empty_node = parent(empty_node, empty_node);
            node = parent(node, empty_node);
        }
        assert_eq!(Tree::new(vec![first, second, third]).root(), node);
        assert_eq!(Tree::new(Vec::new()).root(), parent(empty_node, empty_node));
    }

    #[test]
    fn path_gives_the_root() {
        let leaves: Vec<Fr> = (1u8..=6).map(Fr::from).collect();
        let tree = Tree::new(leaves.clone());
        for slot in [0, 3, 5, 6, 1000, (1 << 24) - 1].into_iter().filter_map(Slot::from_u64) {
            let leaf = leaves.get(slot.index()).copied().unwrap_or_else(Fr::zero);
            let mut index = slot.index();
            let root = tree.path(slot).into_iter().fold(leaf, |node, sibling| {
                let is_left_child = index & 1 == 0;
                index >>= 1;
                if is_left_child { parent(node, sibling) } else { parent(sibling, node) }
            });
            assert_eq!(root, tree.root());
        }
    }

    #[test]
    fn slot_must_be_in_the_tree() {
        assert!(Slot::from_u64((1 << 24) - 1).is_some());
        assert!(Slot::from_u64(1 << 24).is_none());
    }
}
