pub(crate) const BITS_PER_BYTE: usize = 8;
const NIBBLE_BIT_LEN: usize = 4;
pub(crate) const NIBBLES_PER_BYTE: usize = BITS_PER_BYTE / NIBBLE_BIT_LEN;
pub(crate) const NIBBLE_PAD: char = 'F';
pub(crate) const DECIMAL_BASE: u32 = 10;

pub(crate) const CA_PUBKEY_BIT_LEN: usize = 1984;
pub(crate) const RSA_EXPONENT: u8 = 3;
pub(crate) const ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN: usize = 36;
pub(crate) const ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN: usize = 42;
pub(crate) const SHA1_ALGORITHM_ID: u8 = 0x01;
pub(crate) const RSA_ALGORITHM_ID: u8 = 0x01;

pub(crate) const RECOVERED_DATA_HEADER: u8 = 0x6A;
pub(crate) const RECOVERED_DATA_TRAILER: u8 = 0xBC;
pub(crate) const PAD_BYTE: u8 = 0xBB;
pub(crate) const ISSUER_CERT_FORMAT: u8 = 0x02;
pub(crate) const ICC_CERT_FORMAT: u8 = 0x04;
pub(crate) const DDA_SIGNATURE_FORMAT: u8 = 0x05;
pub(crate) const VISA_FDDA_SIGNATURE_FORMAT: u8 = 0x95;

pub(crate) const NONCE_BYTE_LEN: usize = 4;
pub(crate) const AMOUNT_AUTHORISED_BYTE_LEN: usize = 6;
pub(crate) const CARD_AUTH_RELATED_DATA_MIN_BYTE_LEN: usize = 5;
pub(crate) const CARD_AUTH_RELATED_DATA_MAX_BYTE_LEN: usize = 16;
pub(crate) const ISSUER_ID_BYTE_LEN: usize = 4;
pub(crate) const SERIAL_BYTE_LEN: usize = 3;
pub(crate) const PAN_BYTE_LEN: usize = 10;
pub(crate) const PAN_PREFIX_DIGIT_COUNT: usize = 12;
pub(crate) const BIN_DIGIT_COUNT: usize = 6;

const HEADER_BYTE_LEN: usize = 1;
const HASH_BYTE_LEN: usize = 20;
const TRAILER_BYTE_LEN: usize = 1;
pub(crate) const ENVELOPE_BYTE_LEN: usize = HEADER_BYTE_LEN + HASH_BYTE_LEN + TRAILER_BYTE_LEN;

pub(crate) const RECORD_TEMPLATE_TAG: u8 = 0x70;
pub(crate) const RESPONSE_TEMPLATE_TAG: u8 = 0x77;
pub(crate) const BER_LONG_LENGTH_FLAG: u8 = 0x80;
pub(crate) const BER_ONE_LENGTH_BYTE: u8 = BER_LONG_LENGTH_FLAG | 1;
pub(crate) const STATUS_WORD_SUCCESS: [u8; 2] = [0x90, 0x00];
pub(crate) const AIP_TAG_LIST: [u8; 1] = [0x82];

pub(crate) const READ_RECORD_CLA: u8 = 0x00;
pub(crate) const READ_RECORD_INS: u8 = 0xB2;
pub(crate) const SFI_BIT_OFFSET: u8 = 3;
pub(crate) const P2_RECORD_NUMBER: u8 = 0x04;
pub(crate) const GENERATE_AC_CLA: u8 = 0x80;
pub(crate) const GENERATE_AC_INS: u8 = 0xAE;
pub(crate) const P1_ARQC_WITH_CDA: u8 = 0x90;
pub(crate) const P2_NONE: u8 = 0x00;
pub(crate) const LE_ANY: u8 = 0x00;
