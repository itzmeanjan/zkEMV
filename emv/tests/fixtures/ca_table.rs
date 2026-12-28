use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};

use crate::{
    GENERATOR,
    layout::{CA_PUBKEY_BIT_LEN, RSA_EXPONENT},
    pretty_json,
    rsa::RsaKey,
};

pub(crate) const TEST_CA_KEY_INDEX: u8 = 0xEE;
const RID_BYTE_LEN: usize = 5;
const TEST_RIDS: [[u8; RID_BYTE_LEN]; 2] = [[0xA0, 0x00, 0x00, 0x00, 0x03], [0xA0, 0x00, 0x00, 0x00, 0x04]];

#[derive(Serialize)]
struct CaTableJson {
    sources: [Source; 1],
    fields: FieldDescriptions,
    keys: [CaKeyJson; TEST_RIDS.len()],
}

#[derive(Serialize)]
struct Source {
    url: &'static str,
    retrieved: Option<&'static str>,
}

#[derive(Deserialize)]
struct PublishedCaTable {
    fields: FieldDescriptions,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FieldDescriptions {
    scheme: String,
    rid: String,
    index: String,
    exponent: String,
    modulus_bits: String,
    modulus: String,
    checksum: String,
    expires: String,
}

#[derive(Serialize)]
struct CaKeyJson {
    scheme: &'static str,
    rid: String,
    index: String,
    exponent: String,
    modulus_bits: usize,
    modulus: String,
    checksum: String,
    expires: Option<&'static str>,
}

impl CaKeyJson {
    fn new(rid: [u8; RID_BYTE_LEN], modulus: &[u8]) -> Self {
        let checksum = Sha1::new()
            .chain_update(rid)
            .chain_update([TEST_CA_KEY_INDEX])
            .chain_update(modulus)
            .chain_update([RSA_EXPONENT])
            .finalize();
        Self {
            scheme: "TEST",
            rid: const_hex::encode_upper(rid),
            index: const_hex::encode_upper([TEST_CA_KEY_INDEX]),
            exponent: const_hex::encode_upper([RSA_EXPONENT]),
            modulus_bits: CA_PUBKEY_BIT_LEN,
            modulus: const_hex::encode_upper(modulus),
            checksum: const_hex::encode_upper(checksum),
            expires: None,
        }
    }
}

pub(crate) fn test_ca_table_json(ca_key: &RsaKey, published_ca_table: &[u8]) -> String {
    let published: PublishedCaTable = serde_json::from_slice(published_ca_table).unwrap();
    let modulus = ca_key.modulus();
    pretty_json(&CaTableJson {
        sources: [Source {
            url: GENERATOR,
            retrieved: None,
        }],
        fields: published.fields,
        keys: TEST_RIDS.map(|rid| CaKeyJson::new(rid, &modulus)),
    })
}
