mod json;
mod tree;

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use ark_bn254::Fr;
use ark_ff::{Field, PrimeField, Zero};

use crate::{
    Error, Result,
    field::ToBeByteArray,
    layout::{BINARY_BASE, DECIMAL_BASE, FIELD_BYTE_LEN, NIBBLE_BIT_LEN, NIBBLE_MASK, NIBBLES_PER_BYTE},
};
use tree::Tree;
pub(crate) use tree::{Slot, TREE_DEPTH};

const PAN_PREFIX_DIGIT_COUNT: usize = 12;
pub(crate) const PACKED_PAN_PREFIX_BYTE_LEN: usize = PAN_PREFIX_DIGIT_COUNT / NIBBLES_PER_BYTE;
const MAX_PAN_PREFIX: u64 = DecimalDigitCount(PAN_PREFIX_DIGIT_COUNT).max_value();
const COUNTRY_CODE_DIGIT_COUNT: usize = 3;
const MAX_COUNTRY_CODE: u64 = DecimalDigitCount(COUNTRY_CODE_DIGIT_COUNT).max_value();
const CARD_TYPE_COUNT: u64 = 3;

const PAN_PREFIX_BIT_LEN: u32 = u64::BITS - MAX_PAN_PREFIX.leading_zeros();
const COUNTRY_CODE_BIT_LEN: u32 = u64::BITS - MAX_COUNTRY_CODE.leading_zeros();
const CARD_TYPE_BIT_LEN: u32 = u64::BITS - CARD_TYPE_COUNT.leading_zeros();
const BRAND_CODE_BIT_LEN: u32 = u8::BITS;
const COMMERCIAL_FLAG_BIT_LEN: u32 = 1;
const LEAF_VERSION: u64 = 1;

struct DecimalDigitCount(usize);

impl DecimalDigitCount {
    const fn max_value(self) -> u64 {
        let mut power: u64 = 1;
        let mut digit = 0;
        while digit < self.0 {
            power = power.saturating_mul(DECIMAL_BASE);
            digit = digit.saturating_add(1);
        }
        power.saturating_sub(1)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardType {
    Credit,
    Debit,
    Prepaid,
}

impl CardType {
    const ALL: [Self; 3] = [Self::Credit, Self::Debit, Self::Prepaid];

    pub(crate) fn code(self) -> u64 {
        match self {
            Self::Credit => 1,
            Self::Debit => 2,
            Self::Prepaid => 3,
        }
    }

    pub(crate) fn from_code(code: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|card_type| card_type.code() == code)
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "credit" => Some(Self::Credit),
            "debit" => Some(Self::Debit),
            "prepaid" => Some(Self::Prepaid),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CountryCode(u16);

impl CountryCode {
    #[must_use]
    pub fn from_u16(code: u16) -> Option<Self> {
        (code != 0 && u64::from(code) <= MAX_COUNTRY_CODE).then_some(Self(code))
    }

    #[must_use]
    pub fn to_u16(self) -> u16 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrandCode(NonZeroU8);

impl BrandCode {
    #[must_use]
    pub fn from_u8(code: u8) -> Option<Self> {
        NonZeroU8::new(code).map(Self)
    }

    #[must_use]
    pub fn to_u8(self) -> u8 {
        self.0.get()
    }
}

#[derive(Debug)]
struct BrandNames(Vec<String>);

impl BrandNames {
    fn new(names: Vec<String>) -> Result<Self> {
        if names.iter().any(String::is_empty) {
            return Err(Error::InvalidBinTable("brand is empty"));
        }
        if names.len() > u8::MAX.into() {
            return Err(Error::InvalidBinTable("more than 255 brands"));
        }
        if names.iter().collect::<BTreeSet<_>>().len() != names.len() {
            return Err(Error::InvalidBinTable("a brand is listed twice"));
        }
        Ok(Self(names))
    }

    fn name_of(&self, code: BrandCode) -> Option<&str> {
        let index = usize::from(code.to_u8()).checked_sub(1)?;
        self.0.get(index).map(String::as_str)
    }

    fn code_of(&self, name: &str) -> Option<BrandCode> {
        let index = self.0.iter().position(|listed_name| listed_name == name)?;
        u8::try_from(index).ok()?.checked_add(1).and_then(BrandCode::from_u8)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PanPrefix(u64);

impl PanPrefix {
    pub(crate) fn from_u64(prefix: u64) -> Option<Self> {
        (prefix <= MAX_PAN_PREFIX).then_some(Self(prefix))
    }

    pub(crate) fn from_packed_digits(bytes: [u8; PACKED_PAN_PREFIX_BYTE_LEN]) -> Option<Self> {
        bytes
            .into_iter()
            .flat_map(|byte| [byte >> NIBBLE_BIT_LEN, byte & NIBBLE_MASK])
            .map(u64::from)
            .try_fold(0u64, |prefix, digit| {
                (digit < DECIMAL_BASE).then(|| prefix.saturating_mul(DECIMAL_BASE).saturating_add(digit))
            })
            .and_then(Self::from_u64)
    }

    pub(crate) fn to_u64(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BinAttributes {
    country_code: CountryCode,
    card_type: CardType,
    brand_code: BrandCode,
    commercial: bool,
}

impl BinAttributes {
    pub(crate) fn country_code(self) -> CountryCode {
        self.country_code
    }

    pub(crate) fn card_type(self) -> CardType {
        self.card_type
    }

    pub(crate) fn brand_code(self) -> BrandCode {
        self.brand_code
    }

    pub(crate) fn is_commercial(self) -> bool {
        self.commercial
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BinRange {
    low: PanPrefix,
    high: PanPrefix,
    attributes: BinAttributes,
}

impl BinRange {
    fn new(low: PanPrefix, high: PanPrefix, attributes: BinAttributes) -> Option<Self> {
        (low <= high).then_some(Self { low, high, attributes })
    }

    pub(crate) fn low(&self) -> PanPrefix {
        self.low
    }

    pub(crate) fn high(&self) -> PanPrefix {
        self.high
    }

    pub(crate) fn attributes(&self) -> BinAttributes {
        self.attributes
    }

    fn leaf(&self) -> Fr {
        [
            (u64::from(self.attributes.commercial), COMMERCIAL_FLAG_BIT_LEN),
            (u64::from(self.attributes.brand_code.to_u8()), BRAND_CODE_BIT_LEN),
            (self.attributes.card_type.code(), CARD_TYPE_BIT_LEN),
            (u64::from(self.attributes.country_code.to_u16()), COUNTRY_CODE_BIT_LEN),
            (self.high.to_u64(), PAN_PREFIX_BIT_LEN),
            (self.low.to_u64(), PAN_PREFIX_BIT_LEN),
        ]
        .into_iter()
        .fold(Fr::from(LEAF_VERSION), |leaf, (value, bit_len)| {
            leaf * Fr::from(BINARY_BASE).pow([u64::from(bit_len)]) + Fr::from(value)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinRoot([u8; FIELD_BYTE_LEN]);

impl BinRoot {
    #[must_use]
    pub fn to_be_bytes(self) -> [u8; FIELD_BYTE_LEN] {
        self.0
    }

    #[must_use]
    pub fn from_be_bytes(bytes: [u8; FIELD_BYTE_LEN]) -> Option<Self> {
        let root = Self::from_field(Fr::from_be_bytes_mod_order(&bytes));
        (root.0 == bytes).then_some(root)
    }

    pub(crate) fn to_field(self) -> Fr {
        Fr::from_be_bytes_mod_order(&self.0)
    }

    fn from_field(root: Fr) -> Self {
        Self(root.to_be_byte_array())
    }
}

pub(crate) struct BinMembership {
    range: BinRange,
    slot: Slot,
    siblings: [Fr; TREE_DEPTH],
}

impl BinMembership {
    pub(crate) fn range(&self) -> &BinRange {
        &self.range
    }

    pub(crate) fn slot(&self) -> Slot {
        self.slot
    }

    pub(crate) fn siblings(&self) -> &[Fr; TREE_DEPTH] {
        &self.siblings
    }
}

#[derive(Debug)]
pub struct BinTable {
    brand_names: BrandNames,
    range_by_slot: BTreeMap<Slot, BinRange>,
    slot_by_low: BTreeMap<PanPrefix, Slot>,
    tree: Tree,
}

impl BinTable {
    fn new(brand_names: BrandNames, range_by_slot: BTreeMap<Slot, BinRange>) -> Result<Self> {
        let mut ranges: Vec<&BinRange> = range_by_slot.values().collect();
        ranges.sort_unstable_by_key(|range| range.low);
        if ranges.windows(2).any(|pair| matches!(pair, [lower, upper] if lower.high >= upper.low)) {
            return Err(Error::InvalidBinTable("ranges overlap"));
        }

        let slot_by_low = range_by_slot.iter().map(|(&slot, range)| (range.low, slot)).collect();
        let mut leaves = vec![Fr::zero(); range_by_slot.last_key_value().map_or(0, |(slot, _)| slot.index().saturating_add(1))];
        for (slot, range) in &range_by_slot {
            if let Some(leaf) = leaves.get_mut(slot.index()) {
                *leaf = range.leaf();
            }
        }
        Ok(Self {
            brand_names,
            range_by_slot,
            slot_by_low,
            tree: Tree::new(leaves),
        })
    }

    #[must_use]
    pub fn root(&self) -> BinRoot {
        BinRoot::from_field(self.tree.root())
    }

    #[must_use]
    pub fn brand_name(&self, code: BrandCode) -> Option<&str> {
        self.brand_names.name_of(code)
    }

    pub(crate) fn membership(&self, pan_prefix: PanPrefix) -> Option<BinMembership> {
        let (_, &slot) = self.slot_by_low.range(..=pan_prefix).next_back()?;
        let &range = self.range_by_slot.get(&slot)?;
        (pan_prefix <= range.high).then(|| BinMembership {
            range,
            slot,
            siblings: self.tree.path(slot),
        })
    }
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;
    use ark_ff::Zero;

    use super::{BinAttributes, BinRange, BinRoot, BinTable, BrandCode, CardType, CountryCode, PanPrefix, Tree};

    const TABLE: &[u8] = br#"{
        "tree": {"depth": 24, "prefix_digits": 12},
        "brands": ["VISA", "VISA/DANKORT"],
        "ranges": [
            {"slot": 5, "low": 457100000000, "high": 457100399999, "country": 208, "type": "debit", "brand": "VISA/DANKORT", "commercial": false},
            {"slot": 1, "low": 457100400000, "high": 457100409999, "country": 208, "type": "debit", "brand": "VISA", "commercial": false},
            {"slot": 2, "low": 457100410000, "high": 457100999999, "country": 208, "type": "debit", "brand": "VISA/DANKORT", "commercial": false},
            {"slot": 3, "low": 457102000000, "high": 457102999999, "country": 208, "type": "debit", "brand": "VISA", "commercial": false}
        ]
    }"#;

    fn widest_range() -> Option<BinRange> {
        BinRange::new(
            PanPrefix::from_u64(1)?,
            PanPrefix::from_u64(999_999_999_999)?,
            BinAttributes {
                country_code: CountryCode::from_u16(999)?,
                card_type: CardType::Prepaid,
                brand_code: BrandCode::from_u8(7)?,
                commercial: true,
            },
        )
    }

    #[test]
    fn leaf_layout() {
        let expected: u128 = 0x30_7FE7_E8D4_A50F_FF00_0000_0001;
        assert_eq!(widest_range().map(|range| range.leaf()), Some(Fr::from(expected)));
    }

    #[test]
    fn root_known_answer() {
        let mut leaves = vec![Fr::zero(); 5];
        leaves.extend(widest_range().map(|range| range.leaf()));
        assert_eq!(
            const_hex::encode(BinRoot::from_field(Tree::new(leaves).root()).to_be_bytes()),
            "297d4dd4a82f4c56e9367532bd636f3a617638f25392938f317fbc4af114147a"
        );
    }

    #[test]
    fn values_outside_their_digit_count_are_rejected() {
        assert!(PanPrefix::from_u64(0).is_some());
        assert!(PanPrefix::from_u64(1_000_000_000_000).is_none());
        assert!(CountryCode::from_u16(1).is_some());
        assert!(CountryCode::from_u16(0).is_none());
        assert!(CountryCode::from_u16(1000).is_none());
        assert!(BrandCode::from_u8(0).is_none());
    }

    #[test]
    fn packed_digits_are_read_high_nibble_first() {
        let pan_prefix = |bytes| PanPrefix::from_packed_digits(bytes).map(PanPrefix::to_u64);
        assert_eq!(pan_prefix([0x41, 0x23, 0x45, 0x67, 0x89, 0x01]), Some(412_345_678_901));
        assert_eq!(pan_prefix([0x41, 0x23, 0x45, 0x67, 0x89, 0x0F]), None, "a padding nibble is not a digit");
    }

    #[test]
    fn membership_is_of_the_range_holding_the_prefix() {
        let table = BinTable::from_json(TABLE).ok();
        let slot_and_brand_code = |pan_prefix| {
            let membership = table.as_ref()?.membership(PanPrefix::from_u64(pan_prefix)?)?;
            Some((membership.slot().index(), membership.range().attributes().brand_code().to_u8()))
        };
        assert_eq!(slot_and_brand_code(457_100_000_000), Some((5, 2)), "lowest prefix");
        assert_eq!(slot_and_brand_code(457_100_399_999), Some((5, 2)), "highest prefix");
        assert_eq!(slot_and_brand_code(457_100_400_000), Some((1, 1)));
        assert_eq!(slot_and_brand_code(457_100_999_999), Some((2, 2)));
        assert_eq!(slot_and_brand_code(457_101_000_000), None, "gap between ranges");
        assert_eq!(slot_and_brand_code(457_099_999_999), None, "before the first range");
        assert_eq!(slot_and_brand_code(457_103_000_000), None, "after the last range");
    }
}
