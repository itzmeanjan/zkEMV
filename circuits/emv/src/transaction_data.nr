use crate::{bytes, card_chain::{AMOUNT_AUTHORISED_BYTE_LEN, CURRENCY_CODE_BYTE_LEN}};

global CDOL1_TAG: u8 = 0x8C;
global CDOL1_TAG_AND_LENGTH_BYTE_LEN: u32 = 2;

global AMOUNT_OTHER_BYTE_LEN: u32 = 6;
global COUNTRY_CODE_BYTE_LEN: u32 = 2;
global VERIFICATION_RESULTS_BYTE_LEN: u32 = 5;

global CDOL1_START_BYTE_LEN: u32 = 14;
global CDOL1_START: [u8; CDOL1_START_BYTE_LEN] = [
    0x9F,
    0x02,
    AMOUNT_AUTHORISED_BYTE_LEN as u8,
    0x9F,
    0x03,
    AMOUNT_OTHER_BYTE_LEN as u8,
    0x9F,
    0x1A,
    COUNTRY_CODE_BYTE_LEN as u8,
    0x95,
    VERIFICATION_RESULTS_BYTE_LEN as u8,
    0x5F,
    0x2A,
    CURRENCY_CODE_BYTE_LEN as u8,
];
global CDOL1_START_END: u32 = CDOL1_TAG_AND_LENGTH_BYTE_LEN + CDOL1_START_BYTE_LEN;

global AMOUNT_OFFSET: u32 = 0;
global CURRENCY_CODE_OFFSET: u32 = AMOUNT_OFFSET
    + AMOUNT_AUTHORISED_BYTE_LEN
    + AMOUNT_OTHER_BYTE_LEN
    + COUNTRY_CODE_BYTE_LEN
    + VERIFICATION_RESULTS_BYTE_LEN;
global CURRENCY_CODE_END: u32 = CURRENCY_CODE_OFFSET + CURRENCY_CODE_BYTE_LEN;

pub fn assert_cdol1_start<let S: u32>(static_data: BoundedVec<u8, S>) {
    // Safety: the bytes at the hint are compared below.
    let cdol1_offset = unsafe { find_cdol1(static_data) };
    assert(
        cdol1_offset + CDOL1_START_END <= static_data.len(),
        "no supported CDOL1 in the signed static data",
    );

    let static_data = static_data.storage();
    assert_eq(static_data[cdol1_offset], CDOL1_TAG, "no supported CDOL1 in the signed static data");
    let start: [u8; CDOL1_START_BYTE_LEN] =
        bytes::read(static_data, cdol1_offset + CDOL1_TAG_AND_LENGTH_BYTE_LEN);
    assert_eq(
        bytes::be_bytes_to_field(start),
        bytes::be_bytes_to_field(CDOL1_START),
        "no supported CDOL1 in the signed static data",
    );
}

pub(crate) fn assert_zero_amount_and_currency<let T: u32>(transaction_data: BoundedVec<u8, T>) {
    assert(transaction_data.len() >= CURRENCY_CODE_END, "transaction data is too short");

    let transaction_data = transaction_data.storage();
    for i in AMOUNT_OFFSET..AMOUNT_OFFSET + AMOUNT_AUTHORISED_BYTE_LEN {
        assert_eq(transaction_data[i], 0, "amount is not zero");
    }
    for i in CURRENCY_CODE_OFFSET..CURRENCY_CODE_END {
        assert_eq(transaction_data[i], 0, "currency code is not zero");
    }
}

unconstrained fn find_cdol1<let S: u32>(static_data: BoundedVec<u8, S>) -> u32 {
    let mut found = 0;
    for offset in 0..S {
        if offset + CDOL1_START_END <= static_data.len() {
            let start: [u8; CDOL1_START_BYTE_LEN] = bytes::read(
                static_data.storage(),
                offset + CDOL1_TAG_AND_LENGTH_BYTE_LEN,
            );
            if (static_data.get(offset) == CDOL1_TAG) & (start == CDOL1_START) {
                found = offset;
            }
        }
    }

    found
}
