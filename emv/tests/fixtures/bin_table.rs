use num_bigint::BigUint;
use serde::Serialize;

use crate::{
    GENERATOR,
    card_profile::{BinAttributes, CardProfile, CardType},
    layout::{BIN_DIGIT_COUNT, DECIMAL_BASE, PAN_PREFIX_DIGIT_COUNT},
    merkle::{MerkleTree, TREE_DEPTH},
    pretty_json,
};

const LEAF_FORMAT: &str = "low + high·2^40 + country·2^80 + type·2^90 + brand·2^92 + commercial·2^100 + 2^101; 0 if empty. type: credit 1, debit 2, prepaid 3.";
const NODE_FORMAT: &str = "Poseidon2 (noir-lang/poseidon v0.3.0, t = 4) of the left and right child.";
const ROOT_HEX_DIGIT_COUNT: usize = 64;

const MAX_PAN_PREFIX: u64 = 999_999_999_999;
const MAX_COUNTRY_CODE: u64 = 999;
const PAN_PREFIX_BIT_LEN: u32 = u64::BITS - MAX_PAN_PREFIX.leading_zeros();
const COUNTRY_CODE_BIT_LEN: u32 = u64::BITS - MAX_COUNTRY_CODE.leading_zeros();
const CARD_TYPE_BIT_LEN: u32 = u8::BITS - CardType::Prepaid.code().leading_zeros();
const BRAND_CODE_BIT_LEN: u32 = u8::BITS;
const COMMERCIAL_FLAG_BIT_LEN: u32 = 1;
const LEAF_VERSION: u128 = 1;

#[derive(Serialize)]
struct BinTableJson<'table> {
    source: Source,
    tree: TreeDescription,
    brands: &'table [&'static str],
    ranges: &'table [BinRange],
}

#[derive(Serialize)]
struct Source {
    repository: &'static str,
}

#[derive(Serialize)]
struct TreeDescription {
    depth: usize,
    prefix_digits: usize,
    leaf: &'static str,
    node: &'static str,
    root: String,
}

#[derive(Serialize)]
pub(crate) struct BinRange {
    pub(crate) slot: usize,
    pub(crate) low: u64,
    pub(crate) high: u64,
    #[serde(flatten)]
    pub(crate) attributes: BinAttributes,
}

pub(crate) struct BinMembership<'table> {
    pub(crate) range: &'table BinRange,
    pub(crate) brand_code: u8,
    pub(crate) siblings: Vec<BigUint>,
}

pub(crate) struct BinTable {
    brands: Vec<&'static str>,
    ranges: Vec<BinRange>,
    tree: MerkleTree,
}

impl BinTable {
    pub(crate) fn of_profiles(profiles: &[CardProfile]) -> Self {
        let mut brands: Vec<&str> = profiles.iter().map(|profile| profile.bin_attributes.brand).collect();
        brands.sort_unstable();
        brands.dedup();

        let prefixes_per_bin = u64::from(DECIMAL_BASE).pow(u32::try_from(PAN_PREFIX_DIGIT_COUNT - BIN_DIGIT_COUNT).unwrap());
        let mut profiles_by_bin: Vec<(u64, &CardProfile)> = profiles.iter().map(|profile| (profile.bin().parse().unwrap(), profile)).collect();
        profiles_by_bin.sort_unstable_by_key(|&(bin, _)| bin);
        let ranges: Vec<BinRange> = profiles_by_bin
            .into_iter()
            .enumerate()
            .map(|(slot, (bin, profile))| BinRange {
                slot,
                low: bin * prefixes_per_bin,
                high: (bin + 1) * prefixes_per_bin - 1,
                attributes: profile.bin_attributes,
            })
            .collect();

        let tree = MerkleTree::new(ranges.iter().map(|range| range.leaf(brand_code(&brands, range))));
        Self { brands, ranges, tree }
    }

    pub(crate) fn root(&self) -> BigUint {
        self.tree.root()
    }

    pub(crate) fn membership(&self, pan: &str) -> BinMembership<'_> {
        let pan_prefix: u64 = pan[..PAN_PREFIX_DIGIT_COUNT].parse().unwrap();
        let range = self
            .ranges
            .iter()
            .find(|range| (range.low..=range.high).contains(&pan_prefix))
            .unwrap_or_else(|| panic!("no range holds PAN prefix {pan_prefix}"));
        BinMembership {
            range,
            brand_code: brand_code(&self.brands, range),
            siblings: self.tree.siblings(range.slot),
        }
    }

    pub(crate) fn to_json(&self) -> String {
        let json = pretty_json(&BinTableJson {
            source: Source { repository: GENERATOR },
            tree: TreeDescription {
                depth: TREE_DEPTH,
                prefix_digits: PAN_PREFIX_DIGIT_COUNT,
                leaf: LEAF_FORMAT,
                node: NODE_FORMAT,
                root: format!("{:0ROOT_HEX_DIGIT_COUNT$x}", self.root()),
            },
            brands: &self.brands,
            ranges: &self.ranges,
        });
        emv::BinTable::from_json(json.as_bytes()).unwrap();
        json
    }
}

impl BinRange {
    fn leaf(&self, brand_code: u8) -> u128 {
        [
            (u128::from(self.attributes.commercial), COMMERCIAL_FLAG_BIT_LEN),
            (u128::from(brand_code), BRAND_CODE_BIT_LEN),
            (u128::from(self.attributes.card_type.code()), CARD_TYPE_BIT_LEN),
            (u128::from(self.attributes.country), COUNTRY_CODE_BIT_LEN),
            (u128::from(self.high), PAN_PREFIX_BIT_LEN),
            (u128::from(self.low), PAN_PREFIX_BIT_LEN),
        ]
        .into_iter()
        .fold(LEAF_VERSION, |leaf, (value, bit_len)| {
            assert_eq!(value >> bit_len, 0);
            (leaf << bit_len) | value
        })
    }
}

fn brand_code(brands: &[&str], range: &BinRange) -> u8 {
    let index = brands.iter().position(|&brand| brand == range.attributes.brand).unwrap();
    u8::try_from(index + 1).unwrap()
}
