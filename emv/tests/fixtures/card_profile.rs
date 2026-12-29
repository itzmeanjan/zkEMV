use emv::OdaMethod;
use serde::Serialize;

use crate::{
    Rng,
    layout::{AIP_TAG_LIST, BIN_DIGIT_COUNT, DDA_SIGNATURE_FORMAT, VISA_FDDA_SIGNATURE_FORMAT},
    random_bytes,
    synthetic::ber_tlv,
};

const MASTERCARD_STATIC_RECORD_BYTE_LEN: usize = 129;
const CDOL1_BYTE_LEN: usize = 33;
pub(crate) const MASTERCARD_CONTACTLESS_CDOL1: &str = "9F02069F03069F1A0295055F2A029A039C019F37049F35019F45029F4C089F3403";
const VISA_STATIC_RECORD_BYTE_LEN: usize = 20;

pub(crate) struct CardProfile {
    pub(crate) oda_method: OdaMethod,
    pub(crate) package: &'static str,
    pub(crate) fixture_name: &'static str,
    pub(crate) test_vectors_module: &'static str,
    pub(crate) application_id: &'static str,
    pub(crate) pan_without_check_digit: &'static str,
    pub(crate) dynamic_signature_format: u8,
    pub(crate) dynamic_signature_source: &'static str,
    pub(crate) application_interchange_profile: [u8; 2],
    pub(crate) signed_record: Option<SignedRecord>,
    pub(crate) bin_attributes: BinAttributes,
}

impl CardProfile {
    pub(crate) const ALL: [Self; 4] = [
        Self {
            oda_method: OdaMethod::Fdda,
            package: "visa/fdda",
            fixture_name: "visa_fdda",
            test_vectors_module: "vectors",
            application_id: "A0000000031010",
            pan_without_check_digit: "999990000000000",
            dynamic_signature_format: VISA_FDDA_SIGNATURE_FORMAT,
            dynamic_signature_source: "GPO",
            application_interchange_profile: [0x20, 0x00],
            signed_record: None,
            bin_attributes: BinAttributes {
                country: 999,
                card_type: CardType::Credit,
                brand: "VISA",
                commercial: false,
            },
        },
        Self {
            oda_method: OdaMethod::Dda,
            package: "mastercard/dda",
            fixture_name: "mastercard_dda",
            test_vectors_module: "vectors",
            application_id: "A0000000041010",
            pan_without_check_digit: "999991000000000",
            dynamic_signature_format: DDA_SIGNATURE_FORMAT,
            dynamic_signature_source: "INTERNAL AUTHENTICATE",
            application_interchange_profile: [0x19, 0x80],
            signed_record: Some(SignedRecord {
                sfi: 2,
                number: 1,
                layout: RecordLayout::Mastercard(Cdol1::Random),
            }),
            bin_attributes: BinAttributes {
                country: 998,
                card_type: CardType::Prepaid,
                brand: "MASTERCARD",
                commercial: true,
            },
        },
        Self {
            oda_method: OdaMethod::Fdda,
            package: "visa/fdda",
            fixture_name: "visa_fdda_oda",
            test_vectors_module: "vectors_oda",
            application_id: "A0000000031010",
            pan_without_check_digit: "999992000000000",
            dynamic_signature_format: DDA_SIGNATURE_FORMAT,
            dynamic_signature_source: "GPO",
            application_interchange_profile: [0x20, 0x00],
            signed_record: Some(SignedRecord {
                sfi: 3,
                number: 3,
                layout: RecordLayout::Visa,
            }),
            bin_attributes: BinAttributes {
                country: 997,
                card_type: CardType::Debit,
                brand: "VISA",
                commercial: false,
            },
        },
        Self {
            oda_method: OdaMethod::Cda,
            package: "mastercard/cda",
            fixture_name: "mastercard_cda",
            test_vectors_module: "vectors",
            application_id: "A0000000041010",
            pan_without_check_digit: "999993000000000",
            dynamic_signature_format: DDA_SIGNATURE_FORMAT,
            dynamic_signature_source: "GENERATE AC",
            application_interchange_profile: [0x19, 0x80],
            signed_record: Some(SignedRecord {
                sfi: 6,
                number: 1,
                layout: RecordLayout::Mastercard(Cdol1::Contactless),
            }),
            bin_attributes: BinAttributes {
                country: 996,
                card_type: CardType::Credit,
                brand: "MASTERCARD",
                commercial: false,
            },
        },
    ];

    pub(crate) fn bin(&self) -> &'static str {
        &self.pan_without_check_digit[..BIN_DIGIT_COUNT]
    }
}

#[derive(Clone, Copy, Serialize)]
pub(crate) struct BinAttributes {
    pub(crate) country: u16,
    #[serde(rename = "type")]
    pub(crate) card_type: CardType,
    pub(crate) brand: &'static str,
    pub(crate) commercial: bool,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum CardType {
    Credit,
    Debit,
    Prepaid,
}

impl CardType {
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Credit => 1,
            Self::Debit => 2,
            Self::Prepaid => 3,
        }
    }
}

pub(crate) struct SignedRecord {
    pub(crate) sfi: u8,
    pub(crate) number: u8,
    layout: RecordLayout,
}

impl SignedRecord {
    pub(crate) fn template_value(&self, packed_pan: &[u8], rng: &mut Rng) -> Vec<u8> {
        let template_value: Vec<u8> = self
            .layout
            .data_objects(packed_pan, rng)
            .iter()
            .flat_map(|(tag, value)| ber_tlv(tag, value))
            .collect();
        assert_eq!(template_value.len(), self.layout.template_value_byte_len());
        template_value
    }
}

enum Cdol1 {
    Random,
    Contactless,
}

impl Cdol1 {
    fn value(&self, rng: &mut Rng) -> Vec<u8> {
        match self {
            Self::Random => random_bytes(rng, CDOL1_BYTE_LEN),
            Self::Contactless => const_hex::decode(MASTERCARD_CONTACTLESS_CDOL1).unwrap(),
        }
    }
}

enum RecordLayout {
    Visa,
    Mastercard(Cdol1),
}

impl RecordLayout {
    const fn template_value_byte_len(&self) -> usize {
        match self {
            Self::Visa => VISA_STATIC_RECORD_BYTE_LEN,
            Self::Mastercard(_) => MASTERCARD_STATIC_RECORD_BYTE_LEN,
        }
    }

    fn data_objects(&self, packed_pan: &[u8], rng: &mut Rng) -> Vec<(&'static [u8], Vec<u8>)> {
        match self {
            Self::Visa => vec![
                (&[0x5F, 0x24], vec![0x49, 0x12, 0x31]),
                (&[0x5A], packed_pan.to_vec()),
                (&[0x9F, 0x4A], AIP_TAG_LIST.to_vec()),
            ],
            Self::Mastercard(cdol1) => vec![
                (&[0x5F, 0x25], vec![0x26, 0x01, 0x01]),
                (&[0x5F, 0x24], vec![0x49, 0x12, 0x31]),
                (&[0x5A], packed_pan.to_vec()),
                (&[0x5F, 0x34], vec![0x01]),
                (&[0x9F, 0x07], vec![0xFF, 0x00]),
                (&[0x8C], cdol1.value(rng)),
                (&[0x8D], random_bytes(rng, 12)),
                (&[0x8E], random_bytes(rng, 14)),
                (&[0x9F, 0x0D], random_bytes(rng, 5)),
                (&[0x9F, 0x0E], random_bytes(rng, 5)),
                (&[0x9F, 0x0F], random_bytes(rng, 5)),
                (&[0x5F, 0x28], vec![0x09, 0x99]),
                (&[0x9F, 0x4A], AIP_TAG_LIST.to_vec()),
            ],
        }
    }
}
