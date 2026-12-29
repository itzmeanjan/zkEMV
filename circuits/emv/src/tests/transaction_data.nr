use crate::{
    bytes::{concat, decode_hex},
    card_chain::assert_transaction_data_hash,
    sha1::digest_var,
    transaction_data::{assert_cdol1_start, assert_zero_amount_and_currency},
};

global SUPPORTED_START: [u8; 14] = decode_hex("9f02069f03069f1a0295055f2a02");

fn static_data(cdol1_start: [u8; 14]) -> BoundedVec<u8, 64> {
    let mut data = BoundedVec::new();
    data.extend_from_array([0x9F, 0x07, 0x02, 0xFF, 0x00, 0x8C, 0x11]);
    data.extend_from_array(cdol1_start);
    data.extend_from_array([0x9A, 0x03, 0x9C]);
    data
}

fn transaction_data() -> BoundedVec<u8, 119> {
    let mut data = BoundedVec::from_array([0xFF; 73]);
    for i in 0..6 {
        data.set(i, 0);
    }
    data.set(19, 0);
    data.set(20, 0);
    data
}

#[test]
fn supported_cdol1_ok() {
    assert_cdol1_start(static_data(SUPPORTED_START));
}

#[test(should_fail_with = "no supported CDOL1 in the signed static data")]
fn cdol1_with_currency_before_amount_fails() {
    assert_cdol1_start(static_data(decode_hex("5f2a029f02069f03069f1a029505")));
}

#[test(should_fail_with = "no supported CDOL1 in the signed static data")]
fn cdol1_with_another_amount_length_fails() {
    let mut start = SUPPORTED_START;
    start[2] = 5;
    assert_cdol1_start(static_data(start));
}

#[test(should_fail_with = "no supported CDOL1 in the signed static data")]
fn same_list_under_the_cdol2_tag_fails() {
    let mut data = static_data(SUPPORTED_START);
    data.set(5, 0x8D);
    assert_cdol1_start(data);
}

#[test(should_fail_with = "no supported CDOL1 in the signed static data")]
fn cdol1_past_the_signed_length_fails() {
    let mut storage = [0; 64];
    let cdol1 = concat([0x8C, 0x0E], SUPPORTED_START);
    for i in 0..16 {
        storage[8 + i] = cdol1[i];
    }
    assert_cdol1_start(BoundedVec::from_parts(storage, 23));
}

#[test(should_fail_with = "no supported CDOL1 in the signed static data")]
fn no_static_data_fails() {
    assert_cdol1_start(BoundedVec::<u8, 64>::new());
}

#[test]
fn zero_amount_and_currency_ok() {
    assert_zero_amount_and_currency(transaction_data());
}

#[test(should_fail_with = "amount is not zero")]
fn nonzero_first_amount_byte_fails() {
    let mut data = transaction_data();
    data.set(0, 1);
    assert_zero_amount_and_currency(data);
}

#[test(should_fail_with = "amount is not zero")]
fn nonzero_last_amount_byte_fails() {
    let mut data = transaction_data();
    data.set(5, 1);
    assert_zero_amount_and_currency(data);
}

#[test(should_fail_with = "currency code is not zero")]
fn nonzero_first_currency_byte_fails() {
    let mut data = transaction_data();
    data.set(19, 1);
    assert_zero_amount_and_currency(data);
}

#[test(should_fail_with = "currency code is not zero")]
fn nonzero_last_currency_byte_fails() {
    let mut data = transaction_data();
    data.set(20, 1);
    assert_zero_amount_and_currency(data);
}

#[test(should_fail_with = "transaction data is too short")]
fn data_without_the_whole_currency_fails() {
    assert_zero_amount_and_currency(BoundedVec::<u8, 119>::from_array([0; 20]));
}

fn recovered_data(icc_dynamic_number_byte_len: u8, hash: [u8; 20]) -> [u8; 144] {
    let mut m = [0; 144];
    m[4] = icc_dynamic_number_byte_len;
    for i in 0..20 {
        m[5 + icc_dynamic_number_byte_len as u32 + 9 + i] = hash[i];
    }
    m
}

#[test]
fn hash_after_the_shortest_and_longest_icc_dynamic_number_ok() {
    let hash = digest_var(transaction_data());
    assert_transaction_data_hash(recovered_data(2, hash), transaction_data());
    assert_transaction_data_hash(recovered_data(8, hash), transaction_data());
}

#[test(should_fail_with = "transaction data hash mismatch")]
fn changed_hash_fails() {
    let mut hash = digest_var(transaction_data());
    hash[19] ^= 1;
    assert_transaction_data_hash(recovered_data(8, hash), transaction_data());
}

#[test(should_fail_with = "transaction data hash mismatch")]
fn truncated_transaction_data_fails() {
    let hash = digest_var(transaction_data());
    let mut data = transaction_data();
    let _ = data.pop();
    assert_transaction_data_hash(recovered_data(8, hash), data);
}
