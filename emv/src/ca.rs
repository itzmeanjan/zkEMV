use std::collections::HashSet;

use serde_json::Value;
use sha1::{Digest, Sha1};

use crate::{
    Error, Proof, Result, YearMonth,
    layout::{BYTE_TOP_BIT, RID_BYTE_LEN, RSA_EXPONENT},
    scheme::CA_PUBKEY_BYTE_LEN,
};

const DATE_PART_DIGIT_COUNTS: [usize; 3] = [4, 2, 2];
const DAYS: std::ops::RangeInclusive<u8> = 1..=31;

#[derive(Debug)]
pub struct CaTable {
    entries: Vec<CaTableEntry>,
}

impl CaTable {
    pub fn from_json(json: &[u8]) -> Result<Self> {
        let document: Value = serde_json::from_slice(json).map_err(|_| Error::InvalidCaTable("not JSON"))?;
        let entries = document
            .get("keys")
            .and_then(Value::as_array)
            .ok_or(Error::InvalidCaTable("no keys array"))?
            .iter()
            .map(CaTableEntry::from_json)
            .collect::<Result<Vec<_>>>()?;

        let mut identities = HashSet::new();
        if !entries
            .iter()
            .all(|entry| identities.insert((entry.rid, entry.ca_pubkey_index, entry.modulus.len())))
        {
            return Err(Error::InvalidCaTable("two keys of the same length share a RID and index"));
        }
        Ok(Self { entries })
    }

    pub fn lookup(&self, rid: [u8; RID_BYTE_LEN], ca_pubkey_index: u8) -> Result<CaKey> {
        self.ca_keys(|entry| entry.rid == rid && entry.ca_pubkey_index == ca_pubkey_index)
            .next()
            .ok_or(Error::UntrustedCaKey)
    }

    pub fn lookup_by_proof(&self, proof: &Proof) -> Result<CaKey> {
        self.ca_keys(|_| true)
            .find(|ca_key| proof.unverified_public_inputs().starts_with(&ca_key.modulus_limbs()))
            .ok_or(Error::UntrustedCaKey)
    }

    fn ca_keys(&self, is_wanted: impl Fn(&CaTableEntry) -> bool) -> impl Iterator<Item = CaKey> {
        self.entries.iter().filter(move |entry| is_wanted(entry)).filter_map(|entry| {
            Some(CaKey {
                modulus: entry.circuit_modulus()?,
                expiry_month: self.earliest_expiry_month(&entry.modulus),
            })
        })
    }

    fn earliest_expiry_month(&self, modulus: &[u8]) -> Option<ExpiryMonth> {
        self.entries
            .iter()
            .filter(|entry| entry.modulus == modulus)
            .filter_map(|entry| entry.expiry_month)
            .min()
    }
}

#[derive(Debug)]
struct CaTableEntry {
    rid: [u8; RID_BYTE_LEN],
    ca_pubkey_index: u8,
    exponent: Vec<u8>,
    modulus: Vec<u8>,
    expiry_month: Option<ExpiryMonth>,
}

impl CaTableEntry {
    fn from_json(key: &Value) -> Result<Self> {
        let decode_hex = |field: &'static str| -> Result<Vec<u8>> {
            let hex = key.get(field).and_then(Value::as_str).ok_or(Error::InvalidCaTable("missing field"))?;
            const_hex::decode(hex).map_err(|_| Error::InvalidCaTable("invalid hex"))
        };
        let rid: [u8; RID_BYTE_LEN] = decode_hex("rid")?.try_into().map_err(|_| Error::InvalidCaTable("RID is not 5 bytes"))?;
        let [ca_pubkey_index]: [u8; 1] = decode_hex("index")?.try_into().map_err(|_| Error::InvalidCaTable("index is not 1 byte"))?;
        let exponent = decode_hex("exponent")?;
        let modulus = decode_hex("modulus")?;

        let checksum = Sha1::new()
            .chain_update(rid)
            .chain_update([ca_pubkey_index])
            .chain_update(&modulus)
            .chain_update(&exponent)
            .finalize();
        if decode_hex("checksum")? != checksum.as_slice() {
            return Err(Error::InvalidCaTable("checksum mismatch"));
        }

        let expiry_month = match key.get("expires") {
            None | Some(Value::Null) => None,
            Some(expires) => Some(
                expires
                    .as_str()
                    .and_then(ExpiryMonth::from_iso_date)
                    .ok_or(Error::InvalidCaTable("expires is not a YYYY-MM-DD date of the years 2000 to 2099"))?,
            ),
        };
        Ok(Self {
            rid,
            ca_pubkey_index,
            exponent,
            modulus,
            expiry_month,
        })
    }

    fn circuit_modulus(&self) -> Option<CaModulus> {
        (self.exponent == [RSA_EXPONENT]).then(|| CaModulus::from_be_bytes(&self.modulus)).flatten()
    }
}

#[derive(Debug)]
pub struct CaKey {
    modulus: CaModulus,
    expiry_month: Option<ExpiryMonth>,
}

impl CaKey {
    pub(crate) fn modulus(&self) -> &[u8; CA_PUBKEY_BYTE_LEN] {
        &self.modulus.0
    }

    pub(crate) fn check_not_expired(&self, current_month: YearMonth) -> Result<()> {
        match self.expiry_month {
            Some(expiry_month) if expiry_month.is_before(current_month) => Err(Error::ExpiredCaKey),
            Some(_) | None => Ok(()),
        }
    }
}

#[derive(Debug)]
struct CaModulus([u8; CA_PUBKEY_BYTE_LEN]);

impl CaModulus {
    fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: [u8; CA_PUBKEY_BYTE_LEN] = bytes.try_into().ok()?;
        let [most_significant_byte, ..] = bytes;
        (most_significant_byte & BYTE_TOP_BIT != 0).then_some(Self(bytes))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ExpiryMonth(YearMonth);

impl ExpiryMonth {
    fn from_iso_date(date: &str) -> Option<Self> {
        let parts: Vec<&str> = date.split('-').collect();
        let &[year, month, day] = parts.as_slice() else {
            return None;
        };
        let has_only_digits = parts.iter().all(|part| part.bytes().all(|byte| byte.is_ascii_digit()));
        if !has_only_digits || [year, month, day].map(str::len) != DATE_PART_DIGIT_COUNTS || !DAYS.contains(&day.parse().ok()?) {
            return None;
        }
        YearMonth::new(year.parse().ok()?, month.parse().ok()?).ok().map(Self)
    }

    fn is_before(self, current_month: YearMonth) -> bool {
        self.0 < current_month
    }
}

#[cfg(test)]
mod tests {
    use super::{CaKey, CaModulus, CaTable, CaTableEntry, ExpiryMonth};
    use crate::{
        Error, YearMonth,
        layout::{RID_BYTE_LEN, RSA_EXPONENT},
        scheme::CA_PUBKEY_BYTE_LEN,
    };

    #[test]
    fn key_is_valid_through_its_expiry_month() {
        let key = CaKey {
            modulus: CaModulus([0xFF; CA_PUBKEY_BYTE_LEN]),
            expiry_month: ExpiryMonth::from_iso_date("2026-09-15"),
        };
        assert!(key.expiry_month.is_some());
        for (year, month) in [(2025, 12), (2026, 8), (2026, 9)] {
            assert!(
                YearMonth::new(year, month)
                    .and_then(|current_month| key.check_not_expired(current_month))
                    .is_ok()
            );
        }
        for (year, month) in [(2026, 10), (2027, 1)] {
            let outcome = YearMonth::new(year, month).and_then(|current_month| key.check_not_expired(current_month));
            assert!(matches!(outcome, Err(Error::ExpiredCaKey)));
        }
    }

    #[test]
    fn entries_with_one_modulus_are_one_key_with_the_earliest_expiry_month() {
        let entry = |first_rid_byte: u8, expires: Option<&str>| CaTableEntry {
            rid: [first_rid_byte; RID_BYTE_LEN],
            ca_pubkey_index: 1,
            exponent: vec![RSA_EXPONENT],
            modulus: vec![0xFF; CA_PUBKEY_BYTE_LEN],
            expiry_month: expires.and_then(ExpiryMonth::from_iso_date),
        };
        let table = CaTable {
            entries: vec![entry(1, None), entry(2, Some("2028-12-31")), entry(3, Some("2027-06-30"))],
        };
        for first_rid_byte in [1, 2, 3] {
            let expiry_month = table.lookup([first_rid_byte; RID_BYTE_LEN], 1).ok().and_then(|key| key.expiry_month);
            assert_eq!(expiry_month.map(|month| month.0.yymm()), Some(2706));
        }
    }

    #[test]
    fn key_without_an_expiry_month_does_not_expire() {
        let key = CaKey {
            modulus: CaModulus([0xFF; CA_PUBKEY_BYTE_LEN]),
            expiry_month: None,
        };
        assert!(YearMonth::new(2099, 12).and_then(|current_month| key.check_not_expired(current_month)).is_ok());
    }
}
