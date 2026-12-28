use emv::OdaMethod;
use num_bigint::BigUint;

use crate::{
    bin_table::{BinMembership, BinTable},
    card_profile::CardProfile,
    layout::{BITS_PER_BYTE, ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN},
    rsa::RsaKey,
    synthetic::SyntheticTap,
};

const TODAY_YYMM: u32 = 2609;
const SCOPE: u32 = 0x5_C09E;
const DISCLOSURE_BIT_LEN: u32 = 4;
const DISCLOSE_ALL: u32 = (1 << DISCLOSURE_BIT_LEN) - 1;
const LIMB_BIT_LEN: usize = 120;

const CARD_TYPE_NAME: &str = "Card";

enum NoirValue {
    Bool(bool),
    Integer(BigUint),
    Integers(Vec<BigUint>),
    Bytes(Vec<u8>),
    BoundedBytes(Vec<u8>),
    Struct(NoirStruct),
}

impl NoirValue {
    fn integer(number: impl Into<BigUint>) -> Self {
        Self::Integer(number.into())
    }

    fn zero_padded(mut bytes: Vec<u8>, byte_len: usize) -> Self {
        bytes.resize(byte_len, 0);
        Self::Bytes(bytes)
    }

    fn to_noir(&self) -> String {
        match self {
            Self::Bool(boolean) => boolean.to_string(),
            Self::Integer(number) => format!("{number:#x}"),
            Self::Integers(numbers) => {
                let numbers: Vec<String> = numbers.iter().map(|number| format!("{number:#x}")).collect();
                format!("[{}]", numbers.join(", "))
            }
            Self::Bytes(bytes) => format!("decode_hex(\"{}\")", const_hex::encode(bytes)),
            Self::BoundedBytes(bytes) => {
                format!("BoundedVec::from_array(decode_hex::<_, {}>(\"{}\"))", bytes.len(), const_hex::encode(bytes))
            }
            Self::Struct(noir_struct) => noir_struct.to_noir(),
        }
    }
}

struct NoirStruct {
    type_name: &'static str,
    fields: Vec<(&'static str, NoirValue)>,
}

impl NoirStruct {
    fn type_names(&self) -> Vec<&'static str> {
        let nested = self.fields.iter().filter_map(|(_, value)| match value {
            NoirValue::Struct(noir_struct) => Some(noir_struct.type_names()),
            NoirValue::Bool(_) | NoirValue::Integer(_) | NoirValue::Integers(_) | NoirValue::Bytes(_) | NoirValue::BoundedBytes(_) => None,
        });
        [self.type_name].into_iter().chain(nested.flatten()).collect()
    }

    fn to_noir(&self) -> String {
        let fields: Vec<String> = self.fields.iter().map(|(name, value)| format!("{name}: {}", value.to_noir())).collect();
        format!("{} {{ {} }}", self.type_name, fields.join(", "))
    }
}

struct ByteArrayGlobal {
    name: String,
    bytes: Vec<u8>,
}

impl ByteArrayGlobal {
    fn to_noir(&self) -> String {
        format!(
            "pub global {}: [u8; {}] = {};",
            self.name,
            self.bytes.len(),
            NoirValue::Bytes(self.bytes.clone()).to_noir()
        )
    }
}

pub(crate) struct Inputs {
    parameters: [(&'static str, NoirStruct); 4],
    icc_modulus: ByteArrayGlobal,
    fdda_length_bounds: Vec<ByteArrayGlobal>,
    dda_signature_of_cda_card: Option<ByteArrayGlobal>,
}

impl Inputs {
    pub(crate) fn new(profile: &CardProfile, tap: &SyntheticTap, ca_key: &RsaKey, bin_table: &BinTable, static_data_capacity: usize) -> Self {
        assert!(
            tap.static_data().len() <= static_data_capacity,
            "{}: static data exceeds the circuit's bound",
            profile.fixture_name
        );
        Self {
            parameters: [
                ("TRUST_ANCHORS", trust_anchors(ca_key, bin_table)),
                ("CHALLENGE", challenge(tap)),
                ("CARD", card(profile, tap)),
                ("BIN_MEMBERSHIP", bin_membership(bin_table.membership(tap.pan()))),
            ],
            icc_modulus: ByteArrayGlobal {
                name: "ICC_MODULUS".to_owned(),
                bytes: tap.icc_modulus().to_vec(),
            },
            fdda_length_bounds: tap
                .fdda_length_bounds()
                .iter()
                .flat_map(|bound| {
                    [
                        ("CARD_AUTH_RELATED_DATA", &bound.card_auth_related_data),
                        ("SIGNED_DYNAMIC_APP_DATA", &bound.signed_dynamic_app_data),
                    ]
                    .map(|(field, bytes)| ByteArrayGlobal {
                        name: format!("{}_{field}", bound.name),
                        bytes: bytes.clone(),
                    })
                })
                .collect(),
            dda_signature_of_cda_card: tap.dda_signature_of_cda_card().map(|signature| ByteArrayGlobal {
                name: "DDA_SIGNED_DYNAMIC_APP_DATA".to_owned(),
                bytes: signature.to_vec(),
            }),
        }
    }

    pub(crate) fn to_noir(&self) -> String {
        let mut emv_items: Vec<&str> = self
            .parameters
            .iter()
            .flat_map(|(_, parameter)| parameter.type_names())
            .filter(|&type_name| type_name != CARD_TYPE_NAME)
            .chain(["decode_hex"])
            .collect();
        emv_items.sort_unstable_by_key(|item| item.to_lowercase());

        let imports = format!("use crate::{{{CARD_TYPE_NAME}}};\nuse emv::{{{}}};", emv_items.join(", "));
        let parameters = self
            .parameters
            .iter()
            .map(|(name, parameter)| format!("pub global {name}: {} = {};", parameter.type_name, parameter.to_noir()));
        let sections: Vec<String> = [imports, self.icc_modulus.to_noir()]
            .into_iter()
            .chain(parameters)
            .chain(
                self.fdda_length_bounds
                    .iter()
                    .chain(&self.dda_signature_of_cda_card)
                    .map(ByteArrayGlobal::to_noir),
            )
            .collect();
        sections.join("\n\n") + "\n"
    }
}

fn trust_anchors(ca_key: &RsaKey, bin_table: &BinTable) -> NoirStruct {
    NoirStruct {
        type_name: "TrustAnchors",
        fields: vec![
            ("ca_modulus", NoirValue::Integers(modulus_limbs(&ca_key.modulus()))),
            ("bin_root", NoirValue::Integer(bin_table.root())),
        ],
    }
}

fn challenge(tap: &SyntheticTap) -> NoirStruct {
    NoirStruct {
        type_name: "Challenge",
        fields: vec![
            ("nonce", NoirValue::Bytes(tap.nonce().to_vec())),
            ("today_yymm", NoirValue::integer(TODAY_YYMM)),
            ("scope", NoirValue::integer(SCOPE)),
            ("disclosure", NoirValue::integer(DISCLOSE_ALL)),
        ],
    }
}

fn card(profile: &CardProfile, tap: &SyntheticTap) -> NoirStruct {
    let mut fields = vec![
        ("certificates", NoirValue::Struct(certificates(tap))),
        ("signed_dynamic_app_data", NoirValue::Bytes(tap.value_or_empty("9F4B"))),
    ];
    match profile.oda_method {
        OdaMethod::Fdda => fields.push(("card_auth_related_data", NoirValue::BoundedBytes(tap.value_or_empty("9F69")))),
        OdaMethod::Cda | OdaMethod::Dda => {}
    }
    NoirStruct {
        type_name: CARD_TYPE_NAME,
        fields,
    }
}

fn certificates(tap: &SyntheticTap) -> NoirStruct {
    NoirStruct {
        type_name: "Certificates",
        fields: vec![
            ("issuer_pubkey_cert", NoirValue::Bytes(tap.value_or_empty("90"))),
            (
                "issuer_pubkey_remainder",
                NoirValue::zero_padded(tap.value_or_empty("92"), ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN),
            ),
            ("issuer_pubkey_exponent", NoirValue::integer(tap.value_or_empty("9F32")[0])),
            ("icc_pubkey_cert", NoirValue::Bytes(tap.value_or_empty("9F46"))),
            (
                "icc_pubkey_remainder",
                NoirValue::zero_padded(tap.value_or_empty("9F48"), ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN),
            ),
            ("icc_pubkey_exponent", NoirValue::integer(tap.value_or_empty("9F47")[0])),
            ("static_data_to_authenticate", NoirValue::BoundedBytes(tap.static_data().to_vec())),
        ],
    }
}

fn bin_membership(membership: BinMembership<'_>) -> NoirStruct {
    let range = membership.range;
    NoirStruct {
        type_name: "BinMembership",
        fields: vec![
            ("low", NoirValue::integer(range.low)),
            ("high", NoirValue::integer(range.high)),
            ("country", NoirValue::integer(range.attributes.country)),
            ("card_type", NoirValue::integer(range.attributes.card_type.code())),
            ("brand", NoirValue::integer(membership.brand_code)),
            ("commercial", NoirValue::Bool(range.attributes.commercial)),
            ("slot", NoirValue::integer(range.slot)),
            ("siblings", NoirValue::Integers(membership.siblings)),
        ],
    }
}

fn modulus_limbs(modulus: &[u8]) -> Vec<BigUint> {
    let number = BigUint::from_bytes_be(modulus);
    let limb_mask = (BigUint::from(1_u8) << LIMB_BIT_LEN) - 1_u8;
    (0..(modulus.len() * BITS_PER_BYTE).div_ceil(LIMB_BIT_LEN))
        .map(|index| (&number >> (LIMB_BIT_LEN * index)) & &limb_mask)
        .collect()
}
