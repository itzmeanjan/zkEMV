use std::collections::BTreeMap;

use serde_json::Value;

use super::{
    BinAttributes, BinRange, BinRoot, BinTable, BrandNames, CardType, CountryCode, PAN_PREFIX_DIGIT_COUNT, PanPrefix,
    tree::{Slot, TREE_DEPTH},
};
use crate::{Error, Result};

const LEAF: &str = "low + high·2^40 + country·2^80 + type·2^90 + brand·2^92 + commercial·2^100 + 2^101; 0 if empty. type: credit 1, debit 2, prepaid 3.";
const NODE: &str = "Poseidon2 (noir-lang/poseidon v0.3.0, t = 4) of the left and right child.";

impl BinTable {
    pub fn from_json(json: &[u8]) -> Result<Self> {
        let document: Value = serde_json::from_slice(json).map_err(|_| Error::InvalidBinTable("not JSON"))?;
        let tree = TreeDescription(document.get("tree").ok_or(Error::InvalidBinTable("no tree"))?);
        tree.check_format()?;
        let stated_root = tree.root()?;
        let brand_names = BrandNames::from_json(document.get("brands").ok_or(Error::InvalidBinTable("no brands array"))?)?;

        let mut range_by_slot = BTreeMap::new();
        let entries = document
            .get("ranges")
            .and_then(Value::as_array)
            .ok_or(Error::InvalidBinTable("no ranges array"))?;
        for entry in entries.iter().map(RangeEntry) {
            if range_by_slot.insert(entry.slot()?, entry.range(&brand_names)?).is_some() {
                return Err(Error::InvalidBinTable("two ranges share a slot"));
            }
        }

        let table = Self::new(brand_names, range_by_slot)?;
        if stated_root.is_some_and(|stated_root| stated_root != table.root()) {
            return Err(Error::InvalidBinTable("root differs from the ranges' tree"));
        }
        Ok(table)
    }
}

struct TreeDescription<'a>(&'a Value);

impl TreeDescription<'_> {
    fn check_format(&self) -> Result<()> {
        for (key, expected) in [("depth", TREE_DEPTH), ("prefix_digits", PAN_PREFIX_DIGIT_COUNT)] {
            if self.0.get(key) != Some(&Value::from(expected)) {
                return Err(Error::InvalidBinTable("tree depth or prefix digits are not this crate's"));
            }
        }
        for (key, expected) in [("leaf", LEAF), ("node", NODE)] {
            if self.0.get(key).is_some_and(|description| description.as_str() != Some(expected)) {
                return Err(Error::InvalidBinTable("tree leaf or node is not this crate's"));
            }
        }
        Ok(())
    }

    fn root(&self) -> Result<Option<BinRoot>> {
        let Some(root) = self.0.get("root") else {
            return Ok(None);
        };
        root.as_str()
            .and_then(|hex| const_hex::decode_to_array(hex).ok())
            .and_then(BinRoot::from_be_bytes)
            .map(Some)
            .ok_or(Error::InvalidBinTable("root is not a 32-byte hex field element"))
    }
}

impl BrandNames {
    fn from_json(brands: &Value) -> Result<Self> {
        let names = brands
            .as_array()
            .ok_or(Error::InvalidBinTable("no brands array"))?
            .iter()
            .map(|name| name.as_str().map(str::to_owned).ok_or(Error::InvalidBinTable("brand is not a string")))
            .collect::<Result<_>>()?;
        Self::new(names)
    }
}

struct RangeEntry<'a>(&'a Value);

impl RangeEntry<'_> {
    fn slot(&self) -> Result<Slot> {
        Slot::from_u64(self.integer("slot")?).ok_or(Error::InvalidBinTable("slot out of the tree"))
    }

    fn range(&self, brand_names: &BrandNames) -> Result<BinRange> {
        let attributes = BinAttributes {
            country_code: u16::try_from(self.integer("country")?)
                .ok()
                .and_then(CountryCode::from_u16)
                .ok_or(Error::InvalidBinTable("country must be an ISO 3166-1 numeric code"))?,
            card_type: self
                .0
                .get("type")
                .and_then(Value::as_str)
                .and_then(CardType::from_name)
                .ok_or(Error::InvalidBinTable("type must be credit, debit or prepaid"))?,
            brand_code: self
                .0
                .get("brand")
                .and_then(Value::as_str)
                .and_then(|name| brand_names.code_of(name))
                .ok_or(Error::InvalidBinTable("brand missing or not in the brand list"))?,
            commercial: self
                .0
                .get("commercial")
                .and_then(Value::as_bool)
                .ok_or(Error::InvalidBinTable("commercial must be a boolean"))?,
        };
        PanPrefix::from_u64(self.integer("low")?)
            .zip(PanPrefix::from_u64(self.integer("high")?))
            .and_then(|(low, high)| BinRange::new(low, high, attributes))
            .ok_or(Error::InvalidBinTable("range bounds must be 12-digit prefixes, low at most high"))
    }

    fn integer(&self, key: &str) -> Result<u64> {
        self.0
            .get(key)
            .and_then(Value::as_u64)
            .ok_or(Error::InvalidBinTable("range field missing or not an integer"))
    }
}
