use std::ops::BitOr;

use ark_bn254::Fr;

use crate::{BrandCode, CardType, CountryCode, Error, Result, field::ToBeByteArray};

const DISCLOSE_BIT_LEN: usize = 4;
const _: () = assert!(RequestedAttributes::ALL.bits() == (1 << DISCLOSE_BIT_LEN) - 1);
const U64_BYTE_LEN: usize = size_of::<u64>();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestedAttributes(u8);

impl RequestedAttributes {
    pub(crate) const NONE: Self = Self(0);
    pub const COUNTRY: Self = Self(1);
    pub const CARD_TYPE: Self = Self(Self::COUNTRY.0 << 1);
    pub const BRAND: Self = Self(Self::CARD_TYPE.0 << 1);
    pub const COMMERCIAL: Self = Self(Self::BRAND.0 << 1);
    pub const ALL: Self = Self::COUNTRY.union(Self::CARD_TYPE).union(Self::BRAND).union(Self::COMMERCIAL);

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub(crate) const fn bits(self) -> u8 {
        self.0
    }

    pub(crate) const fn from_bits(bits: u8) -> Option<Self> {
        if Self::ALL.contains(Self(bits)) { Some(Self(bits)) } else { None }
    }

    const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    fn decode_circuit_output<T>(self, attribute: Self, output: Fr, decode: impl FnOnce(u64) -> Option<T>) -> Result<Option<T>> {
        let bytes = output.to_be_byte_array();
        let (high, low) = bytes.split_last_chunk::<U64_BYTE_LEN>().ok_or(Error::PublicInputsMismatch)?;
        if high.iter().any(|&byte| byte != 0) {
            return Err(Error::PublicInputsMismatch);
        }
        match (self.contains(attribute), u64::from_be_bytes(*low)) {
            (true, value) => decode(value).map(Some).ok_or(Error::PublicInputsMismatch),
            (false, 0) => Ok(None),
            (false, _) => Err(Error::PublicInputsMismatch),
        }
    }
}

impl BitOr for RequestedAttributes {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.union(other)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisclosedAttributes {
    pub numeric_country_code: Option<CountryCode>,
    pub card_type: Option<CardType>,
    pub brand_code: Option<BrandCode>,
    pub commercial: Option<bool>,
}

impl DisclosedAttributes {
    pub(crate) fn from_circuit_outputs(requested: RequestedAttributes, [country, card_type, brand, commercial]: [Fr; DISCLOSE_BIT_LEN]) -> Result<Self> {
        Ok(Self {
            numeric_country_code: requested.decode_circuit_output(RequestedAttributes::COUNTRY, country, |code| {
                u16::try_from(code).ok().and_then(CountryCode::from_u16)
            })?,
            card_type: requested.decode_circuit_output(RequestedAttributes::CARD_TYPE, card_type, CardType::from_code)?,
            brand_code: requested.decode_circuit_output(RequestedAttributes::BRAND, brand, |code| u8::try_from(code).ok().and_then(BrandCode::from_u8))?,
            commercial: requested.decode_circuit_output(RequestedAttributes::COMMERCIAL, commercial, |flag| match flag {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            })?,
        })
    }
}
