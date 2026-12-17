use std::collections::BTreeMap;

use acir::AcirField;
use ark_bn254::Fr;
use ark_ff::Zero;
use noirc_abi::{Abi, AbiType, InputMap, input_parser::InputValue};
use provekit_common::{FieldElement, NoirElement, utils::noir_to_native};

use crate::{
    BinRoot, CaKey, Card, Challenge, Error, RequestedAttributes, Result,
    bin_table::{BinMembership, BinRange, TREE_DEPTH},
    card::{Certificates, SchemeData},
    field::ToBeByteArray,
    layout::{BITS_PER_BYTE, ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN, RSA_EXPONENT},
    scheme::CA_PUBKEY_BYTE_LEN,
};

const LIMB_BYTE_LEN: usize = 15;

pub(crate) struct PublicInputs<'abi> {
    abi: &'abi Abi,
    values: InputMap,
}

impl<'abi> PublicInputs<'abi> {
    pub(crate) fn new<State>(abi: &'abi Abi, challenge: &Challenge<State>, ca_key: &CaKey) -> Self {
        let trust_anchors = CircuitValue::record([
            ("ca_modulus", ModulusLimbs::from_be_bytes(ca_key.modulus()).into()),
            ("bin_root", challenge.bin_root().map_or_else(Fr::zero, BinRoot::to_field).into()),
        ]);
        let requested_attributes = challenge.requested_attributes().unwrap_or(RequestedAttributes::NONE);
        let challenge = CircuitValue::record([
            ("nonce", challenge.nonce().as_slice().into()),
            ("today_yymm", u64::from(challenge.current_month().yymm()).into()),
            ("scope", challenge.scope().to_field().into()),
            ("disclosure", u64::from(requested_attributes.bits()).into()),
        ]);
        Self {
            abi,
            values: InputMap::from([("trust_anchors".to_owned(), trust_anchors.0), ("challenge".to_owned(), challenge.0)]),
        }
    }

    pub(crate) fn to_fields(&self) -> Result<Vec<FieldElement>> {
        let public_abi = Abi {
            parameters: self.abi.parameters.iter().filter(|parameter| parameter.is_public()).cloned().collect(),
            return_type: None,
            error_types: BTreeMap::new(),
        };
        let witness_map = public_abi.encode(&self.values, None).map_err(|_| self.unknown_circuit())?;
        Ok(witness_map.into_iter().map(|(_, value)| noir_to_native(value)).collect())
    }

    pub(crate) fn with_card(mut self, card: &Card, bin_membership: Option<&BinMembership>) -> Result<ProverInputs> {
        let card_type = CircuitType::of_card(self.abi).ok_or_else(|| self.unknown_circuit())?;
        let certificates = ("certificates", self.certificates(card_type, card.certificates())?);
        let signed_dynamic_app_data = ("signed_dynamic_app_data", card.signed_dynamic_app_data().into());
        let card = match card.scheme_data() {
            SchemeData::VisaFdda { card_auth_related_data } => {
                let capacity = card_type
                    .field("card_auth_related_data")
                    .and_then(CircuitType::bounded_vec_capacity)
                    .ok_or_else(|| self.unknown_circuit())?;
                CircuitValue::record([
                    certificates,
                    signed_dynamic_app_data,
                    (
                        "card_auth_related_data",
                        CircuitValue::bounded_vec(card_auth_related_data.as_bytes(), capacity)?,
                    ),
                ])
            }
            SchemeData::MastercardDda => CircuitValue::record([certificates, signed_dynamic_app_data]),
        };
        self.values.insert("card".to_owned(), card.0);
        self.values.insert("bin_membership".to_owned(), CircuitValue::from(bin_membership).0);
        Ok(ProverInputs(self.values))
    }

    fn certificates(&self, card_type: CircuitType<'_>, certificates: &Certificates) -> Result<CircuitValue> {
        let static_data_capacity = card_type
            .field("certificates")
            .and_then(|certificates_type| certificates_type.field("static_data_to_authenticate"))
            .and_then(CircuitType::bounded_vec_capacity)
            .ok_or_else(|| self.unknown_circuit())?;
        Ok(CircuitValue::record([
            ("issuer_pubkey_cert", certificates.issuer_pubkey_cert().into()),
            (
                "issuer_pubkey_remainder",
                CircuitValue::zero_padded(certificates.issuer_pubkey_remainder(), ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN),
            ),
            ("issuer_pubkey_exponent", u64::from(RSA_EXPONENT).into()),
            ("icc_pubkey_cert", certificates.icc_pubkey_cert().into()),
            (
                "icc_pubkey_remainder",
                CircuitValue::zero_padded(certificates.icc_pubkey_remainder(), ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN),
            ),
            ("icc_pubkey_exponent", u64::from(RSA_EXPONENT).into()),
            (
                "static_data_to_authenticate",
                CircuitValue::bounded_vec(certificates.static_data_to_authenticate(), static_data_capacity)?,
            ),
        ]))
    }

    fn unknown_circuit(&self) -> Error {
        Error::UnknownCircuit(self.abi.parameter_names().into_iter().cloned().collect())
    }
}

pub(crate) struct ProverInputs(InputMap);

impl ProverInputs {
    pub(crate) fn into_input_map(self) -> InputMap {
        self.0
    }
}

#[derive(Clone, Copy)]
struct CircuitType<'abi>(&'abi AbiType);

impl<'abi> CircuitType<'abi> {
    fn of_card(abi: &'abi Abi) -> Option<Self> {
        abi.parameters
            .iter()
            .find(|parameter| parameter.name == "card")
            .map(|parameter| Self(&parameter.typ))
    }

    fn field(self, field_name: &str) -> Option<Self> {
        let AbiType::Struct { fields, .. } = self.0 else {
            return None;
        };
        fields.iter().find(|(name, _)| name == field_name).map(|(_, field_type)| Self(field_type))
    }

    fn bounded_vec_capacity(self) -> Option<usize> {
        let AbiType::Array { length, .. } = self.field("storage")?.0 else {
            return None;
        };
        usize::try_from(*length).ok()
    }
}

struct CircuitValue(InputValue);

impl CircuitValue {
    fn record<const FIELD_COUNT: usize>(fields: [(&str, Self); FIELD_COUNT]) -> Self {
        Self(InputValue::Struct(fields.into_iter().map(|(name, value)| (name.to_owned(), value.0)).collect()))
    }

    fn zero_padded(bytes: &[u8], padded_byte_len: usize) -> Self {
        let mut padded = bytes.to_vec();
        padded.resize(padded_byte_len, 0);
        padded.as_slice().into()
    }

    fn bounded_vec(bytes: &[u8], capacity: usize) -> Result<Self> {
        let byte_len = u64::try_from(bytes.len())
            .ok()
            .filter(|_| bytes.len() <= capacity)
            .ok_or(Error::InvalidCardData("variable-length data exceeds the circuit's bound"))?;
        Ok(Self::record([("storage", Self::zero_padded(bytes, capacity)), ("len", byte_len.into())]))
    }
}

impl From<u64> for CircuitValue {
    fn from(number: u64) -> Self {
        Self(InputValue::Field(number.into()))
    }
}

impl From<Fr> for CircuitValue {
    fn from(field: Fr) -> Self {
        Self(InputValue::Field(NoirElement::from_be_bytes_reduce(&field.to_be_byte_array())))
    }
}

impl From<&[u8]> for CircuitValue {
    fn from(bytes: &[u8]) -> Self {
        bytes.iter().map(|&byte| u64::from(byte).into()).collect()
    }
}

impl From<ModulusLimbs> for CircuitValue {
    fn from(limbs: ModulusLimbs) -> Self {
        limbs.0.into_iter().map(|limb| Self(InputValue::Field(limb.into()))).collect()
    }
}

impl From<Option<&BinMembership>> for CircuitValue {
    fn from(membership: Option<&BinMembership>) -> Self {
        let range_number = |number_of: fn(&BinRange) -> u64| Self::from(membership.map_or(0, |membership| number_of(membership.range())));
        let siblings = membership.map_or([Fr::zero(); TREE_DEPTH], |membership| *membership.siblings());
        Self::record([
            ("low", range_number(|range| range.low().to_u64())),
            ("high", range_number(|range| range.high().to_u64())),
            ("country", range_number(|range| range.attributes().country_code().to_u16().into())),
            ("card_type", range_number(|range| range.attributes().card_type().code())),
            ("brand", range_number(|range| range.attributes().brand_code().to_u8().into())),
            ("commercial", range_number(|range| range.attributes().is_commercial().into())),
            ("slot", membership.map_or_else(Fr::zero, |membership| membership.slot().to_field()).into()),
            ("siblings", siblings.into_iter().map(Self::from).collect()),
        ])
    }
}

impl FromIterator<Self> for CircuitValue {
    fn from_iter<Values: IntoIterator<Item = Self>>(values: Values) -> Self {
        Self(InputValue::Vec(values.into_iter().map(|value| value.0).collect()))
    }
}

struct ModulusLimbs(Vec<u128>);

impl ModulusLimbs {
    fn from_be_bytes(modulus: &[u8; CA_PUBKEY_BYTE_LEN]) -> Self {
        let limb_of = |bytes: &[u8]| bytes.iter().fold(0, |limb: u128, &byte| (limb << BITS_PER_BYTE) | u128::from(byte));
        Self(modulus.rchunks(LIMB_BYTE_LEN).map(limb_of).collect())
    }
}

impl CaKey {
    pub(crate) fn modulus_limbs(&self) -> Vec<FieldElement> {
        ModulusLimbs::from_be_bytes(self.modulus()).0.into_iter().map(FieldElement::from).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{CA_PUBKEY_BYTE_LEN, LIMB_BYTE_LEN, ModulusLimbs};

    #[test]
    fn modulus_limbs_start_with_the_least_significant() {
        let mut modulus = [0; CA_PUBKEY_BYTE_LEN];
        modulus[0] = 0xC0;
        modulus[CA_PUBKEY_BYTE_LEN - LIMB_BYTE_LEN - 1] = 2;
        modulus[CA_PUBKEY_BYTE_LEN - LIMB_BYTE_LEN] = 1;
        modulus[CA_PUBKEY_BYTE_LEN - 1] = 3;

        let limbs = ModulusLimbs::from_be_bytes(&modulus).0;

        assert_eq!(limbs.len(), 17);
        assert!(limbs.starts_with(&[(1 << 112) + 3, 2]));
        assert_eq!(limbs.last(), Some(&(0xC0 << 56)));
    }
}
